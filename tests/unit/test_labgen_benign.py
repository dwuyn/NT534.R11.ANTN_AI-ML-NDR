"""Tests for the seeded benign lab traffic generator."""

from __future__ import annotations

import subprocess
from urllib.parse import urlparse

import pytest

from ndr.labgen import benign
from ndr.labgen.benign import (
    BUSINESS,
    LAB_GATEWAY,
    LAB_GUESTS,
    PROFILES,
    SSH_PASSWORD_ENV,
    SSH_USER,
    BenignAction,
    action_argv,
    plan_day,
    run_action,
)


def test_plan_day_contains_hard_negatives():
    actions = plan_day("client", day_start=0.0, seed=7)
    kinds = {a.kind for a in actions}
    assert {"web", "apt", "ntp", "ssh_admin", "dns_long", "smb"} <= kinds
    scrape = [a for a in plan_day("service", day_start=0.0, seed=7) if a.kind == "monitor"]
    assert {a.params["interval"] for a in scrape} == {15, 30, 60}
    admin = [a for a in actions if a.kind == "ssh_admin"]
    assert all(1 <= a.params["wrong_password"] <= 3 for a in admin)
    night = [a for a in actions if a.kind == "backup"]
    assert night and all(0 <= a.start_offset < 5 * 3600 for a in night)


def test_plan_day_is_seeded_and_bounded():
    assert plan_day("victim", day_start=0.0, seed=3) == plan_day("victim", day_start=0.0, seed=3)
    assert all(0 <= a.start_offset < 86400 for a in plan_day("victim", day_start=0.0, seed=3))


def test_client_plan_adds_smb_and_ssh_admin_hard_negative_rates():
    for seed in (3, 7):
        actions = plan_day("client", day_start=0.0, seed=seed)
        per_client: dict[int, int] = {210: 0, 211: 0, 212: 0}
        for action in actions:
            if action.kind == "smb":
                per_client[action.params["guest"]] += 1
        assert all(count >= 40 for count in per_client.values()), per_client
        admin = [action for action in actions if action.kind == "ssh_admin"]
        assert len(admin) >= 15
        assert all(1 <= action.params["wrong_password"] <= 3 for action in admin)
        scheduled = [
            action
            for action in actions
            if action.kind in {"smb", "ssh_admin"}
        ]
        assert all(
            BUSINESS[0] <= action.start_offset
            and action.start_offset + action.duration <= BUSINESS[1]
            for action in scheduled
        )
    assert plan_day("client", day_start=0.0, seed=7) == plan_day(
        "client", day_start=0.0, seed=7
    )


def test_service_plan_reads_one_backup_from_the_windows_share_nightly():
    backups = [
        action
        for action in plan_day("service", day_start=0.0, seed=7)
        if action.kind == "smb"
    ]
    assert len(backups) == 1
    backup = backups[0]
    assert backup.params["guest"] == 202
    assert backup.params["server"] == "10.77.0.40"
    assert backup.params["read_only"] is True
    assert 0 <= backup.start_offset < 5 * 3600
    script = action_argv(backup)[-1]
    assert "smbclient //10.77.0.40/share" in script
    assert "mget *" in script
    assert "put " not in script


def test_profiles_emit_their_declared_kinds():
    assert set(PROFILES) == {"client", "victim", "service", "windows"}
    for profile, kinds in PROFILES.items():
        planned = {a.kind for a in plan_day(profile, day_start=0.0, seed=5)}
        assert planned == set(kinds)


def test_every_action_carries_a_lab_guest():
    vmids = {guest.vmid for guest in LAB_GUESTS.values()}
    for profile in PROFILES:
        for action in plan_day(profile, day_start=0.0, seed=11):
            assert action.params["guest"] in vmids
            assert action.params["guest"] != LAB_GUESTS["attacker"].vmid
            assert LAB_GUESTS["attacker"].address not in repr(action.params)


def test_guest_table_matches_lab_addressing():
    table = {name: (guest.vmid, guest.address) for name, guest in LAB_GUESTS.items()}
    assert table == {
        "victim": (200, "10.77.0.10"),
        "service": (202, "10.77.0.30"),
        "client1": (210, "10.77.0.11"),
        "client2": (211, "10.77.0.12"),
        "client3": (212, "10.77.0.13"),
        "windows": (400, "10.77.0.40"),
        "attacker": (201, "10.88.0.20"),
    }
    assert LAB_GATEWAY == "10.77.0.1"
    assert LAB_GUESTS["windows"].executor == "qm"
    assert all(
        guest.executor == "pct" for name, guest in LAB_GUESTS.items() if name != "windows"
    )


def test_client_plan_spreads_over_all_clients():
    guests = {a.params["guest"] for a in plan_day("client", day_start=0.0, seed=7)}
    assert guests == {210, 211, 212}


def test_actions_stay_inside_the_day():
    for profile in PROFILES:
        for action in plan_day(profile, day_start=0.0, seed=11):
            assert 0.0 <= action.start_offset < 86400.0
            assert action.duration > 0.0
            assert action.start_offset + action.duration <= 86400.0


def test_plan_rejects_unknown_profile():
    with pytest.raises(ValueError):
        plan_day("desktop", day_start=0.0, seed=1)


def test_action_argv_prefixes_guest_executor():
    client = next(a for a in plan_day("client", day_start=0.0, seed=7) if a.kind == "web")
    client_argv = action_argv(client)
    assert client_argv[:6] == [
        "pct",
        "exec",
        str(client.params["guest"]),
        "--keep-env",
        "1",
        "--",
    ]

    windows = next(a for a in plan_day("windows", day_start=0.0, seed=7) if a.kind == "web")
    windows_argv = action_argv(windows)
    assert windows_argv[:7] == [
        "qm",
        "guest",
        "exec",
        "400",
        "--timeout",
        "600",
        "--",
    ]


def test_ssh_admin_tries_wrong_passwords_before_env_password():
    action = next(
        a for a in plan_day("client", day_start=0.0, seed=7) if a.kind == "ssh_admin"
    )
    script = action_argv(action)[-1]
    assert script.splitlines()[0] == ': "${NDR_LAB_SSH_PASSWORD:?}"'
    assert script.count("sshpass") == action.params["wrong_password"] + 1
    assert "$NDR_LAB_SSH_PASSWORD" in script
    assert script.index("lab-wrong-password") < script.index("$NDR_LAB_SSH_PASSWORD")
    assert action.params["target"] in script


def test_dns_long_queries_legitimate_names_via_lab_resolver():
    action = next(
        a for a in plan_day("client", day_start=0.0, seed=7) if a.kind == "dns_long"
    )
    script = action_argv(action)[-1]
    assert "dig" in script
    assert f"@{action.params['resolver']}" in script
    names = action.params["names"]
    assert len(set(names)) == len(names)
    for name in names:
        assert name in script


def test_smb_client_reads_and_writes_windows_share():
    action = next(a for a in plan_day("client", day_start=0.0, seed=7) if a.kind == "smb")
    script = action_argv(action)[-1]
    assert script.splitlines()[0] == ': "${NDR_LAB_SMB_PASSWORD:?}"'
    assert "smbclient //10.77.0.40/share" in script
    assert "put /etc/hostname" in script
    assert "get " in script


def test_windows_profile_uses_windows_commands():
    actions = plan_day("windows", day_start=0.0, seed=7)
    update = next(a for a in actions if a.kind == "windows_update")
    assert action_argv(update)[7:9] == ["powershell", "-NoProfile"]
    ntp = next(a for a in actions if a.kind == "ntp")
    assert action_argv(ntp)[7] == "w32tm"


def test_run_action_returns_child_exit_code(monkeypatch):
    calls: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess:
        calls.append((list(argv), dict(kwargs)))
        return subprocess.CompletedProcess(argv, 7)

    monkeypatch.setattr(benign.subprocess, "run", fake_run)
    action = next(a for a in plan_day("client", day_start=0.0, seed=7) if a.kind == "web")
    assert run_action(action, timeout=12.0) == 7
    assert calls[0][0] == action_argv(action)
    assert calls[0][1]["timeout"] == 12.0


def test_run_action_maps_timeout_to_124(monkeypatch):
    def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess:
        raise subprocess.TimeoutExpired(argv, float(kwargs["timeout"]))

    monkeypatch.setattr(benign.subprocess, "run", fake_run)
    action = next(a for a in plan_day("client", day_start=0.0, seed=7) if a.kind == "ntp")
    assert run_action(action, timeout=3.0) == 124


def test_action_argv_rejects_unknown_guest_and_kind():
    with pytest.raises(ValueError):
        action_argv(BenignAction("web", 0.0, 1.0, {"guest": 999, "url": "http://x/"}))
    with pytest.raises(ValueError):
        action_argv(BenignAction("mystery", 0.0, 1.0, {"guest": 210}))


def test_backup_accepts_unknown_host_keys():
    backup = next(
        a for a in plan_day("client", day_start=0.0, seed=7) if a.kind == "backup"
    )
    script = action_argv(backup)[-1]
    assert script.splitlines()[0] == ': "${NDR_LAB_SSH_PASSWORD:?}"'
    assert '-e "ssh ' in script
    assert "StrictHostKeyChecking=no" in script


def test_monitor_targets_are_disjoint_between_intervals():
    scrape = [a for a in plan_day("service", day_start=0.0, seed=7) if a.kind == "monitor"]
    interval_by_target: dict[str, int] = {}
    for action in scrape:
        for url in action.params["targets"]:
            target = urlparse(url).netloc
            previous = interval_by_target.setdefault(target, action.params["interval"])
            assert previous == action.params["interval"]
    assert set(interval_by_target.values()) == {15, 30, 60}


def test_monitor_loop_is_bounded_by_planned_duration():
    monitor = next(
        a for a in plan_day("service", day_start=0.0, seed=7) if a.kind == "monitor"
    )
    script = action_argv(monitor)[-1]
    assert script.startswith(f"timeout {int(monitor.duration)}s sh -c ")
    assert script.endswith("|| true")


def test_smb_hard_negative_is_client_to_windows_only():
    assert "smb" not in PROFILES["windows"]
    smb = [
        action
        for profile in ("client", "windows")
        for action in plan_day(profile, day_start=0.0, seed=7)
        if action.kind == "smb"
    ]
    assert smb
    assert all(action.params["guest"] in {210, 211, 212} for action in smb)
    assert all(action.params["server"] == "10.77.0.40" for action in smb)


def test_ftp_hard_negative_uses_labadmin_with_env_guard():
    ftp = [
        action
        for action in plan_day("client", day_start=0.0, seed=7)
        if action.kind == "ftp"
    ]
    assert ftp
    for action in ftp:
        script = action_argv(action)[-1]
        assert "${NDR_LAB_SSH_PASSWORD:?}" in script
        assert f'{SSH_USER}:${{{SSH_PASSWORD_ENV}}}' in script
        assert "anonymous" not in script
        assert action.params["server"] == "10.77.0.10"


@pytest.mark.parametrize(
    "stdout",
    [
        '{\n   "exitcode" : 3,\n   "exited" : 1\n}\n',
        '{"exited": true, "exitcode": 3}',
    ],
)
def test_run_action_parses_qm_guest_json_exit_code(monkeypatch, stdout):
    calls: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess:
        calls.append((list(argv), dict(kwargs)))
        return subprocess.CompletedProcess(argv, 0, stdout, "")

    monkeypatch.setattr(benign.subprocess, "run", fake_run)
    action = next(
        a for a in plan_day("windows", day_start=0.0, seed=7) if a.kind == "web"
    )
    assert run_action(action, timeout=45.0) == 3
    assert calls[0][0][4:6] == ["--timeout", "45"]
    assert calls[0][1]["timeout"] == 50.0
    assert calls[0][1]["capture_output"] is True


@pytest.mark.parametrize(
    "stdout",
    ['{"exitcode": 0, "exited": 0}', '{"exitcode": 0, "exited": false}'],
)
def test_run_action_returns_124_when_qm_guest_has_not_exited(monkeypatch, stdout):
    def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess:
        return subprocess.CompletedProcess(argv, 0, stdout, "")

    monkeypatch.setattr(benign.subprocess, "run", fake_run)
    action = next(
        a for a in plan_day("windows", day_start=0.0, seed=7) if a.kind == "web"
    )
    assert run_action(action, timeout=5.0) == 124

"""Tests for the seeded benign lab traffic generator."""

from __future__ import annotations

import subprocess

import pytest

from ndr.labgen import benign
from ndr.labgen.benign import (
    LAB_GATEWAY,
    LAB_GUESTS,
    PROFILES,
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
    assert client_argv[:4] == ["pct", "exec", str(client.params["guest"]), "--"]

    windows = next(a for a in plan_day("windows", day_start=0.0, seed=7) if a.kind == "web")
    windows_argv = action_argv(windows)
    assert windows_argv[:5] == ["qm", "guest", "exec", "400", "--"]


def test_ssh_admin_tries_wrong_passwords_before_env_password():
    action = next(
        a for a in plan_day("client", day_start=0.0, seed=7) if a.kind == "ssh_admin"
    )
    script = action_argv(action)[-1]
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
    assert "smbclient //10.77.0.40/share" in script
    assert "put /etc/hostname" in script
    assert "get " in script


def test_windows_profile_uses_windows_commands():
    actions = plan_day("windows", day_start=0.0, seed=7)
    update = next(a for a in actions if a.kind == "windows_update")
    assert action_argv(update)[5:7] == ["powershell", "-NoProfile"]
    ntp = next(a for a in actions if a.kind == "ntp")
    assert action_argv(ntp)[5] == "w32tm"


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

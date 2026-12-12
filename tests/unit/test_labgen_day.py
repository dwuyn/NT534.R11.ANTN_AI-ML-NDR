from __future__ import annotations

import json
import time
from datetime import date, datetime

import pytest

from ndr.labgen.day import (
    day_seed,
    day_start_for,
    instance_plan,
    lab_day,
    run_day,
    split_instance,
)


def test_lab_day_uses_the_fixed_lab_timezone():
    assert lab_day(
        datetime.fromisoformat("2026-12-13T00:30:00+07:00").timestamp()
    ) == date(2026, 12, 13)
    assert lab_day(
        datetime.fromisoformat("2026-12-12T23:30:00+07:00").timestamp()
    ) == date(2026, 12, 12)
    # 17:30Z on the 12th is 00:30 on the 13th in the lab.
    assert lab_day(
        datetime.fromisoformat("2026-12-12T17:30:00+00:00").timestamp()
    ) == date(2026, 12, 13)


def test_split_instance_accepts_profile_and_vmid_forms():
    assert split_instance("client-210") == ("client", 210)
    assert split_instance("victim") == ("victim", None)
    # A typo must stay the profile name so plan_day fails loudly.
    assert split_instance("client-abc") == ("client-abc", None)


def test_day_seed_is_stable_and_scoped_to_date_and_profile():
    start = day_start_for("2026-12-12")
    assert day_seed(start, "client") == day_seed(start, "client")
    assert day_seed(start, "client") != day_seed(start, "victim")
    assert day_seed(start, "client") != day_seed(start + 86_400.0, "client")


def test_instance_plan_filters_client_actions_to_one_guest():
    start = day_start_for("2026-12-12")
    whole = instance_plan("client", day_start=start)
    one = instance_plan("client-210", day_start=start)
    assert {action.params["guest"] for action in one} == {210}
    assert 0 < len(one) < len(whole)
    assert one == [
        action for action in whole if action.params.get("guest") == 210
    ]
    with pytest.raises(ValueError):
        instance_plan("nope", day_start=start)


def test_run_day_dry_run_prints_plan_without_running(capsys):
    assert run_day("client-210", day="2026-12-12", dry_run=True) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["instance"] == "client-210"
    assert payload["actions"]
    assert all(a["params"]["guest"] == 210 for a in payload["actions"])


def test_run_day_skips_ended_actions_and_logs_count(monkeypatch, capsys):
    from ndr.labgen.benign import BenignAction

    now = time.time()
    day_start = now - 3600.0
    monkeypatch.setattr("ndr.labgen.day.day_start_for", lambda day: day_start)
    in_progress = BenignAction(
        kind="web",
        start_offset=now - day_start - 5,
        duration=60.0,
        params={"guest": 200},
    )
    ended = BenignAction(
        kind="ntp",
        start_offset=0.0,
        duration=10.0,
        params={"guest": 200},
    )
    monkeypatch.setattr(
        "ndr.labgen.day.instance_plan",
        lambda instance, *, day_start: [ended, in_progress],
    )
    ran: list[str] = []

    def fake_run(action, *, timeout):
        ran.append(action.kind)
        return 0

    monkeypatch.setattr("ndr.labgen.day.run_action", fake_run)
    assert run_day("victim", day="today") == 0
    out = capsys.readouterr().out
    assert ran == ["web"]
    assert '"skipped_past": 1' in out
    assert '"reason": "past"' in out


def test_run_day_skips_actions_that_are_already_late(monkeypatch):
    calls: list[object] = []

    def _fake_run(action, *, timeout):  # noqa: ANN001
        calls.append(action)
        return 0

    monkeypatch.setattr("ndr.labgen.day.run_action", _fake_run)
    assert run_day("victim", day="yesterday") == 0
    assert calls == []

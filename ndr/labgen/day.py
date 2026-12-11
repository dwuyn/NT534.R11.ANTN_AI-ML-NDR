"""Run one seeded benign day; the systemd ``ndr-benign@`` entry point.

The timer starts this at local midnight (and on boot), so the plan is derived
from the local date and the instance name; it is pure and deterministic. Each
planned action runs at its offset from midnight on a bounded thread so a
day-long monitor never blocks the rest of the schedule.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from datetime import date, datetime, time as day_time, timedelta

from ndr.labgen.benign import BenignAction, plan_day, run_action

DEFAULT_GRACE = 300.0
MIN_TIMEOUT = 120.0
TIMEOUT_MARGIN = 60.0
# Threads are joined until the end of the planned day so day-long monitors
# keep running; the process exits after a short tail.
TAIL_SECONDS = 120.0


def day_start_for(day: str, *, now: datetime | None = None) -> float:
    """Local midnight epoch for ``today``, ``yesterday`` or ``YYYY-MM-DD``."""

    current = now or datetime.now()
    if day == "today":
        target = current.date()
    elif day == "yesterday":
        target = current.date() - timedelta(days=1)
    else:
        try:
            target = date.fromisoformat(day)
        except ValueError:
            raise ValueError(
                f"invalid --day {day!r}; use today, yesterday or YYYY-MM-DD"
            ) from None
    return datetime.combine(target, day_time.min).timestamp()


def day_seed(day_start: float, profile: str) -> int:
    """Stable seed for a date/profile pair (never Python's salted ``hash``)."""

    key = f"{date.fromtimestamp(day_start).isoformat()}:{profile}"
    return int.from_bytes(hashlib.sha256(key.encode()).digest()[:4], "big")


def split_instance(instance: str) -> tuple[str, int | None]:
    """Split a systemd instance: ``client-210`` -> ``("client", 210)``.

    Plain profiles (``victim``) have no vmid filter. The numeric suffix must be
    present, otherwise the whole instance is the profile name so a typo fails
    loudly in ``plan_day`` instead of silently selecting nothing.
    """

    profile, separator, suffix = instance.rpartition("-")
    if separator and profile and suffix.isdigit():
        return profile, int(suffix)
    return instance, None


def instance_plan(instance: str, *, day_start: float) -> list[BenignAction]:
    """Plan a profile day, optionally only the actions aimed at one guest."""

    profile, vmid = split_instance(instance)
    actions = plan_day(
        profile, day_start=day_start, seed=day_seed(day_start, profile)
    )
    if vmid is None:
        return actions
    return [
        action
        for action in actions
        if action.params.get("guest") == vmid
    ]


def _timeout_for(action: BenignAction) -> float:
    return max(MIN_TIMEOUT, action.duration + TIMEOUT_MARGIN)


def _run_logged(action: BenignAction) -> None:
    timeout = _timeout_for(action)
    code = run_action(action, timeout=timeout)
    print(
        json.dumps(
            {
                "kind": action.kind,
                "guest": action.params.get("guest"),
                "timeout": timeout,
                "exit": code,
            },
            sort_keys=True,
        ),
        flush=True,
    )


def run_day(
    instance: str,
    *,
    day: str = "today",
    grace: float = DEFAULT_GRACE,
    dry_run: bool = False,
) -> int:
    """Run every action not already late; return 0 when the day is scheduled.

    Actions whose offset passed more than ``grace`` seconds ago (a service
    restarted mid-day) are skipped rather than replayed out of window; the
    output records the skip so a missing run is visible.
    """

    day_start = day_start_for(day)
    actions = instance_plan(instance, day_start=day_start)
    start = time.time()
    late_before = start - grace
    day_end = day_start + 86_400.0

    if dry_run:
        print(
            json.dumps(
                {
                    "instance": instance,
                    "day_start": day_start,
                    "actions": [
                        {
                            "kind": action.kind,
                            "start_offset": action.start_offset,
                            "duration": action.duration,
                            "params": action.params,
                        }
                        for action in actions
                    ],
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0

    threads: list[threading.Thread] = []
    for action in actions:
        due = day_start + action.start_offset
        if due < late_before:
            print(
                json.dumps(
                    {
                        "skipped": action.kind,
                        "guest": action.params.get("guest"),
                        "due": due,
                        "reason": "late",
                    },
                    sort_keys=True,
                ),
                flush=True,
            )
            continue
        delay = due - time.time()
        if delay > 0:
            time.sleep(delay)
        thread = threading.Thread(
            target=_run_logged,
            args=(action,),
            name=f"{instance}:{action.kind}",
            daemon=True,
        )
        thread.start()
        threads.append(thread)

    deadline = max(day_end, time.time()) + TAIL_SECONDS
    for thread in threads:
        remaining = deadline - time.time()
        if remaining <= 0:
            break
        thread.join(remaining)
    return 0

"""Measure what an alert's source did, from Zeek records.

The numbers are computed here and stored with the triage result; the LLM only
explains them. Facts cover every connection of the source in the alert's time
span, so they include its normal traffic.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from itertools import pairwise
from statistics import median
from typing import Any

from ndr.zeek import (
    ConnRecord,
    parse_conn_obj,
    parse_ftp_obj,
    parse_ssh_obj,
)

#: D2 and D3 score 5 minute windows and stamp a detection with the window end,
#: so the activity behind an alert starts this long before ``first_seen``.
WINDOW_SEC = 300
LOG_TYPE_KEY = "_ndr_log_type"

MAX_HOSTS = 5
MAX_PORTS = 15
MAX_ENDPOINTS = 8
MAX_CLIENTS = 3

#: Best outcome wins when one target was tried more than once.
_OUTCOMES = ("answered", "opened_no_data", "refused", "no_answer", "other")
# The client banner is chosen by the remote side; keep it a short plain token.
_BANNER_RE = re.compile(r"[^\w.+-]+")


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _endpoint(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _outcome(record: ConnRecord) -> str:
    if record.conn_state == "REJ":
        return "refused"
    if record.resp_bytes > 0:
        return "answered"
    # A FIN scan opens nothing: Zeek logs a closed port as RSTR, a silent one as SH.
    if record.proto == "tcp" and record.history and set(record.history) <= {"F", "r"}:
        return "refused" if "r" in record.history else "no_answer"
    if record.conn_state in {"S0", "RSTOS0"}:
        return "no_answer"
    if record.conn_state in {"SF", "S1", "S2", "S3", "RSTO", "RSTR"}:
        return "opened_no_data"
    return "other"


def scan_facts(source: str, records: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    best: dict[tuple[str, int, str], str] = {}
    unanswered: list[float] = []
    connections = 0
    for raw in records:
        if raw.get(LOG_TYPE_KEY) != "conn":
            continue
        record = parse_conn_obj(dict(raw))
        if record.orig_h != source or record.proto == "icmp":
            continue
        connections += 1
        outcome = _outcome(record)
        if outcome in {"refused", "no_answer"}:
            unanswered.append(record.ts)
        target = (record.resp_h, record.resp_p, record.proto)
        previous = best.get(target)
        if previous is None or _OUTCOMES.index(outcome) < _OUTCOMES.index(previous):
            best[target] = outcome
    if not best:
        return {}

    totals = Counter(best.values())
    hosts: dict[str, Counter[str]] = {}
    for (host, _, _), outcome in best.items():
        hosts.setdefault(host, Counter())[outcome] += 1
    ranked = sorted(hosts.items(), key=lambda item: (-item[1].total(), item[0]))
    silent = sorted({port for (_, port, _), o in best.items() if o in {"refused", "no_answer"}})

    def endpoints(outcome: str) -> list[str]:
        found = sorted(target for target, o in best.items() if o == outcome)
        return [f"{_endpoint(host, port)}/{proto}" for host, port, proto in found[:MAX_ENDPOINTS]]

    facts: dict[str, Any] = {
        "connections": connections,
        "hosts_contacted": len(hosts),
        "distinct_ports": len({port for _, port, _ in best}),
        "targets_refused": totals["refused"],
        "targets_no_answer": totals["no_answer"],
        "targets_opened_no_data": totals["opened_no_data"],
        "targets_answered": totals["answered"],
        "per_host": [
            {"host": host, "targets": counts.total(), **{o: counts[o] for o in _OUTCOMES if counts[o]}}
            for host, counts in ranked[:MAX_HOSTS]
        ],
        "protocols": dict(Counter(proto for _, _, proto in best)),
    }
    if silent:
        facts["unanswered_ports_sample"] = silent[:MAX_PORTS]
        facts["unanswered_from"] = _iso(min(unanswered))
        facts["unanswered_to"] = _iso(max(unanswered))
    if totals["opened_no_data"]:
        facts["opened_no_data_services"] = endpoints("opened_no_data")
    if totals["answered"]:
        facts["answered_services"] = endpoints("answered")
    return facts


def auth_facts(source: str, records: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Login outcomes per service; a service without failures is left out."""

    # (ts, target, failed, succeeded, no_verdict)
    events: dict[str, list[tuple[float, str, int, bool, bool]]] = {"ssh": [], "ftp": []}
    clients: Counter[str] = Counter()
    for raw in records:
        kind = raw.get(LOG_TYPE_KEY)
        if kind == "ssh":
            ssh = parse_ssh_obj(dict(raw))
            if ssh.orig_h != source:
                continue
            failed = max(0, ssh.auth_attempts - int(ssh.auth_success))
            events["ssh"].append(
                (
                    ssh.ts,
                    _endpoint(ssh.resp_h, ssh.resp_p),
                    failed,
                    ssh.auth_success,
                    ssh.auth_attempts <= 0 and not ssh.auth_success,
                )
            )
            if ssh.client and not ssh.auth_success:
                clients[_BANNER_RE.sub(" ", ssh.client).strip()[:60]] += 1
        elif kind == "ftp":
            ftp = parse_ftp_obj(dict(raw))
            if ftp.orig_h != source or (ftp.command or "").upper() not in {"USER", "PASS"}:
                continue
            events["ftp"].append(
                (
                    ftp.ts,
                    _endpoint(ftp.resp_h, ftp.resp_p),
                    int(ftp.reply_code == 530),
                    ftp.reply_code == 230,
                    False,
                )
            )

    facts: dict[str, Any] = {}
    for service, found in events.items():
        found.sort()
        suspect = [event for event in found if event[2] or event[4]]
        if not suspect:
            continue
        times = [event[0] for event in suspect]
        first: dict[str, float] = {}
        for ts, target, *_ in suspect:
            first.setdefault(target, ts)
        successes = [(ts, target) for ts, target, _, succeeded, _ in found if succeeded]
        after = [(ts, target) for ts, target in successes if target in first and ts > first[target]]
        facts[f"{service}_targets"] = sorted(first)[:MAX_ENDPOINTS]
        facts[f"{service}_failed_logins"] = sum(event[2] for event in suspect)
        facts[f"{service}_from"] = _iso(times[0])
        facts[f"{service}_to"] = _iso(times[-1])
        if len(times) > 2:
            gaps = [later - earlier for earlier, later in pairwise(times)]
            facts[f"{service}_median_gap_seconds"] = round(median(gaps), 1)
        facts[f"{service}_successful_logins_before"] = len(successes) - len(after)
        facts[f"{service}_successful_logins_after"] = len(after)
        if after:
            facts[f"{service}_first_success_after"] = _iso(after[0][0])
        if service == "ssh":
            facts["ssh_sessions_without_verdict"] = sum(event[4] for event in suspect)
            facts["ssh_client_software"] = [name for name, _ in clients.most_common(MAX_CLIENTS)]
    return facts


_BUILDERS = {"port_scan": scan_facts, "brute_force": auth_facts}


def supported(scenario: str | None) -> bool:
    return scenario in _BUILDERS


def build_facts(
    scenario: str | None, source: str | None, records: Iterable[Mapping[str, Any]]
) -> dict[str, Any]:
    """Facts for one alert; empty when the logs say nothing about the source."""

    builder = _BUILDERS.get(scenario or "")
    return builder(source, records) if builder and source else {}

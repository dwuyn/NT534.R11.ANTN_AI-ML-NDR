"""Inventory of the PVE lab topology used as the provisioning gate.

The benign generator and the attack runner execute on the PVE host and reach
the guests through ``pct``/``qm``, so the gate reads the host's own view of the
lab: ``pct list``, ``qm list`` and ``ip -br a``. Guest names and addresses come
from :mod:`ndr.labgen.benign` (one constant table, ledger ruling R7); only the
replay container and the expected host names are local to this module.
"""

from __future__ import annotations

import shlex
import subprocess
from collections.abc import Callable
from typing import Any

from ndr.labgen.benign import LAB_GUESTS

# Capture bridges and the address each must carry (decisions file: vmbr1 is
# the LAN, vmbr2 is the attacker WAN with no Internet).
BRIDGE_ADDRESSES: dict[str, str] = {
    "vmbr1": "10.77.0.1/24",
    "vmbr2": "10.88.0.1/24",
}

REPLAY_VMID = 220
REPLAY_NAME = "ndr-replay"

# Host names (``hostname:`` of each CT / VM name) by vmid. Derived from the
# shared address table so a renumbering ruling only touches one place; the
# Windows host is named ``ndr-win`` rather than ``ndr-windows``.
_HOST_NAME_OVERRIDES = {"windows": "ndr-win"}
EXPECTED_GUESTS: dict[int, tuple[str, str]] = {
    guest.vmid: (
        _HOST_NAME_OVERRIDES.get(guest.name, f"ndr-{guest.name}"),
        guest.executor,
    )
    for guest in LAB_GUESTS.values()
}
EXPECTED_GUESTS[REPLAY_VMID] = (REPLAY_NAME, "pct")

# The two guests that define the topology itself: the target LAN and the SMB
# host. The remaining guests are created by ``bootstrap.sh``; they are still
# parsed and checked when present, and reported in ``missing`` so the
# bootstrap gate can require the full set.
GATE_GUESTS = frozenset({"ndr-victim", "ndr-win"})


def _run(command: str) -> str:
    completed = subprocess.run(
        shlex.split(command), check=False, capture_output=True, text=True
    )
    if completed.returncode != 0:
        stderr = (completed.stderr or "").strip()
        raise RuntimeError(
            f"{command} failed with exit {completed.returncode}: {stderr}"
        )
    return completed.stdout


def _parse_pct(text: str) -> dict[int, dict[str, str]]:
    """Parse ``pct list`` rows: VMID Status Lock Name (lock may be blank)."""

    entries: dict[int, dict[str, str]] = {}
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 3 or not fields[0].isdigit():
            continue
        entries[int(fields[0])] = {"status": fields[1], "name": fields[-1]}
    return entries


def _parse_qm(text: str) -> dict[int, dict[str, str]]:
    """Parse ``qm list`` rows: VMID NAME STATUS MEM(MB) BOOTDISK(GB) PID."""

    entries: dict[int, dict[str, str]] = {}
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 3 or not fields[0].isdigit():
            continue
        entries[int(fields[0])] = {"status": fields[2], "name": fields[1]}
    return entries


def _parse_bridges(text: str) -> dict[str, dict[str, Any]]:
    """Parse ``ip -br a``: IFNAME STATE ADDRESS... and keep vmbr* only."""

    bridges: dict[str, dict[str, Any]] = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 2 or not fields[0].startswith("vmbr"):
            continue
        bridges[fields[0]] = {"state": fields[1], "addresses": fields[2:]}
    return bridges


def inventory(*, runner: Callable[[str], str] = _run) -> dict[str, Any]:
    """Return the lab topology report the provisioning gate consumes.

    ``ok`` requires both capture bridges with their host address and the two
    gate guests running. Every expected guest that exists is also checked for
    its name and running state; absent non-gate guests are listed under
    ``missing`` (bootstrap requires that list to be empty after provisioning).
    """

    pct = _parse_pct(runner("pct list"))
    qm = _parse_qm(runner("qm list"))
    bridges = _parse_bridges(runner("ip -br a"))

    problems: list[str] = []
    for name, address in BRIDGE_ADDRESSES.items():
        bridge = bridges.get(name)
        if bridge is None:
            problems.append(f"{name} is missing")
            continue
        if address not in bridge["addresses"]:
            problems.append(f"{name} does not carry {address}")
        if bridge["state"] not in ("UP", "UNKNOWN"):
            problems.append(f"{name} is {bridge['state']}, not UP")

    guests: dict[str, dict[str, Any]] = {}
    missing: list[str] = []
    for vmid, (expected_name, kind) in sorted(EXPECTED_GUESTS.items()):
        entries = pct if kind == "pct" else qm
        entry = entries.get(vmid)
        if entry is None:
            missing.append(expected_name)
            continue
        guests[expected_name] = {
            "vmid": vmid,
            "kind": kind,
            "status": entry["status"],
        }
        if entry["name"] != expected_name:
            problems.append(
                f"{kind} {vmid} is named {entry['name']!r}, expected "
                f"{expected_name!r}"
            )
        if entry["status"] != "running":
            problems.append(f"{expected_name} ({vmid}) is {entry['status']}")

    problems.extend(
        f"{name} is missing" for name in missing if name in GATE_GUESTS
    )

    return {
        "bridges": [
            {"name": name, **bridge} for name, bridge in bridges.items()
        ],
        "guests": guests,
        "missing": missing,
        "problems": problems,
        "ok": not problems,
    }

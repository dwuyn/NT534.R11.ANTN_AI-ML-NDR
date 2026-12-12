"""Tests for the PVE lab simulator copies (zone/label parametrisations)."""

from __future__ import annotations

import importlib.util
from pathlib import Path

SIM_DIR = Path(__file__).resolve().parents[2] / "lab" / "pve" / "sim"


def _load(relative: str, name: str):
    spec = importlib.util.spec_from_file_location(name, SIM_DIR / relative)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_dns_reassembler_decodes_two_label_lab_zone():
    dns_server = _load("kali/dns_server.py", "lab_dns_server")
    reassembler = dns_server.Reassembler("exfil.lab")
    assert reassembler.add("0-MZXW6YTBOI.exfil.lab") == 0
    assert reassembler.add("1-MZXW6YTBOI.exfil.lab") == 1
    assert reassembler.add("0-MZXW6YTBOI.example.com") is None
    assert reassembler.add("0-MZXW6YTBOI.sub.exfil.lab") is None
    summary = reassembler.summary()
    assert summary is not None
    assert "chunks=2" in summary
    assert "max_seq=1" in summary
    assert "decoded_bytes=12" in summary


def test_dns_exfil_defaults_to_the_lab_zone():
    dns_exfil = _load("victim/dns_exfil.py", "lab_dns_exfil")
    assert dns_exfil.DEFAULT_DOMAIN == "exfil.lab"


def test_beacon_simulator_accepts_the_slow_variant_duration():
    beacon = _load("victim/beacon.py", "lab_beacon")
    assert beacon.MAX_DURATION == 4 * 3600
    assert beacon.MAX_DURATION >= 9000

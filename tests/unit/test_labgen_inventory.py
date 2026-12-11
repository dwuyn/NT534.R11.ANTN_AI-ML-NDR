from __future__ import annotations

from ndr.labgen.inventory import inventory

PCT = "VMID       Status     Lock         Name\n200        running                 ndr-victim\n"
QM = "VMID NAME STATUS MEM(MB) BOOTDISK(GB) PID\n300 tracecat running 10240 50.00 1\n"
FULL_PCT = (
    PCT
    + "201        running                 ndr-attacker\n"
    + "202        running                 ndr-service\n"
    + "210        running                 ndr-client1\n"
    + "211        running                 ndr-client2\n"
    + "212        running                 ndr-client3\n"
    + "220        running                 ndr-replay\n"
)
FULL_QM = QM + "400 ndr-win running 4096 40.00 2\n"
BRIDGES = "vmbr1 UP 10.77.0.1/24\nvmbr2 UP 10.88.0.1/24\n"


def test_inventory_reports_missing_windows_and_bridge():
    outputs = {"pct list": PCT, "qm list": QM, "ip -br a": "vmbr1 UP 10.77.0.1/24\n"}
    report = inventory(runner=lambda cmd: outputs[cmd])
    assert report["ok"] is False
    assert "vmbr2" in " ".join(report["problems"])
    assert "ndr-win" in " ".join(report["problems"])


def test_inventory_ok_when_topology_complete():
    outputs = {"pct list": FULL_PCT, "qm list": FULL_QM, "ip -br a": BRIDGES}
    assert inventory(runner=lambda cmd: outputs[cmd])["ok"] is True


def test_inventory_reports_missing_client_containers():
    pct = "\n".join(FULL_PCT.splitlines()[:3]) + "\n"  # victim + attacker only
    outputs = {"pct list": pct, "qm list": FULL_QM, "ip -br a": BRIDGES}
    report = inventory(runner=lambda cmd: outputs[cmd])
    assert report["ok"] is False
    joined = " ".join(report["problems"])
    assert "ndr-client1 is missing" in joined
    assert "ndr-service is missing" in joined
    assert "ndr-replay is missing" in joined


def test_inventory_reports_the_full_topology_and_no_missing_guests():
    outputs = {"pct list": FULL_PCT, "qm list": FULL_QM, "ip -br a": BRIDGES}
    report = inventory(runner=lambda cmd: outputs[cmd])
    assert report["ok"] is True
    assert report["missing"] == []
    assert report["guests"]["ndr-client2"] == {
        "vmid": 211,
        "kind": "pct",
        "status": "running",
    }
    assert report["guests"]["ndr-win"]["kind"] == "qm"


def test_inventory_flags_stopped_guest_and_missing_bridge_address():
    pct = PCT.replace("running", "stopped", 1)
    outputs = {
        "pct list": pct,
        "qm list": QM + "400 ndr-win running 4096 40.00 2\n",
        "ip -br a": "vmbr1 UP 10.77.0.1/24\nvmbr2 DOWN fe80::1/64\n",
    }
    report = inventory(runner=lambda cmd: outputs[cmd])
    assert report["ok"] is False
    joined = " ".join(report["problems"])
    assert "ndr-victim (200) is stopped" in joined
    assert "vmbr2 does not carry 10.88.0.1/24" in joined


def test_inventory_flags_a_wrongly_named_guest():
    pct = PCT.replace("ndr-victim", "ndr-victim-old")
    outputs = {
        "pct list": pct,
        "qm list": QM + "400 ndr-win running 4096 40.00 2\n",
        "ip -br a": BRIDGES,
    }
    report = inventory(runner=lambda cmd: outputs[cmd])
    assert report["ok"] is False
    assert "expected 'ndr-victim'" in " ".join(report["problems"])

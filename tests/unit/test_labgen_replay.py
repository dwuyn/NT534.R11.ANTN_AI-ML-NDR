from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from ndr.labgen.replay import (
    SURICATA_IMAGE,
    ZEEK_VERSION,
    prepare_lab_v3,
    replay_capture,
    resolve_image_digest,
    write_replay_manifest,
)


class _Runner:
    """Capture docker invocations without touching a container runtime."""

    def __init__(self, returncode: int = 0, stdout: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.cmds: list[list[str]] = []

    def __call__(self, cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess:
        self.cmds.append(list(cmd))
        return subprocess.CompletedProcess(cmd, self.returncode, self.stdout, "")


def _labels(path: Path, *runs: dict) -> Path:
    path.write_text(json.dumps(list(runs)), encoding="utf-8")
    return path


def _run(
    run_id: str, start: str, end: str, *, kind: str = "benign"
) -> dict:
    return {
        "schema_version": "1.0",
        "run_id": run_id,
        "scenario": "benign",
        "kind": kind,
        "variant": "idle",
        "start_ts": start,
        "end_ts": end,
        "tool": "labgen",
        "source": "lab-v3",
        "environment": "pve",
    }


def _conn_event(timestamp: float, uid: str) -> str:
    return json.dumps(
        {
            "ts": timestamp,
            "uid": uid,
            "id.orig_h": "10.77.0.11",
            "id.orig_p": 4000,
            "id.resp_h": "10.77.0.10",
            "id.resp_p": 22,
            "proto": "tcp",
            "conn_state": "SF",
            "history": "ShADadFf",
        }
    )


def _read_lines(path: Path) -> list[dict]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line
    ]


def test_prepare_lab_v3_slices_two_runs(tmp_path):
    raw = tmp_path / "raw"
    raw.mkdir()
    rows = [(1000.0, "10.77.0.11", "10.77.0.10"), (1300.0, "10.77.0.11", "10.77.0.10")]
    (raw / "conn.log").write_text(
        "".join(
            json.dumps({"ts": ts, "uid": f"C{i}", "id.orig_h": src, "id.orig_p": 4000 + i,
                        "id.resp_h": dst, "id.resp_p": 22, "proto": "tcp",
                        "conn_state": "SF", "history": "ShADadFf"}) + "\n"
            for i, (ts, src, dst) in enumerate(rows)
        ), encoding="utf-8")
    labels = tmp_path / "labels.json"
    labels.write_text(json.dumps([
        {"schema_version": "1.0", "run_id": "run-a", "scenario": "benign", "kind": "benign",
         "variant": "idle", "start_ts": "1970-01-01T00:16:00Z", "end_ts": "1970-01-01T00:17:00Z",
         "tool": "labgen", "source": "lab-v3", "environment": "pve"},
        {"schema_version": "1.0", "run_id": "run-b", "scenario": "benign", "kind": "benign",
         "variant": "idle", "start_ts": "1970-01-01T00:21:00Z", "end_ts": "1970-01-01T00:22:00Z",
         "tool": "labgen", "source": "lab-v3", "environment": "pve"},
    ]), encoding="utf-8")
    out = prepare_lab_v3([raw], labels, tmp_path / "lab-v3")
    assert [p.name for p in out] == ["run-a", "run-b"]
    assert len((out[0] / "conn.jsonl").read_text().splitlines()) == 1
    assert (out[0] / "notice.jsonl").exists()
    assert json.loads((out[0] / "run.json").read_text())["run_id"] == "run-a"


def test_prepare_lab_v3_derives_eve_ts_from_iso_timestamp(tmp_path: Path) -> None:
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / "conn.log").write_text(_conn_event(1000.0, "C1") + "\n", encoding="utf-8")
    timestamp = "1970-01-01T00:16:40.500000+0000"
    (raw / "eve.json").write_text(
        json.dumps(
            {
                "timestamp": timestamp,
                "event_type": "alert",
                "src_ip": "10.77.0.11",
                "dest_ip": "10.77.0.10",
                "alert": {"signature": "et-scan"},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    labels = _labels(
        tmp_path / "labels.json",
        _run("run-a", "1970-01-01T00:16:40Z", "1970-01-01T00:17:40Z"),
    )

    out = prepare_lab_v3([raw], labels, tmp_path / "lab-v3")

    events = _read_lines(out[0] / "eve.jsonl")
    assert len(events) == 1
    assert events[0]["ts"] == pytest.approx(1000.5)
    assert events[0]["timestamp"] == timestamp
    assert events[0]["event_type"] == "alert"
    assert events[0]["alert"]["signature"] == "et-scan"


def test_prepare_lab_v3_keeps_numeric_notice_ts(tmp_path: Path) -> None:
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / "conn.log").write_text(_conn_event(1000.0, "C1") + "\n", encoding="utf-8")
    (raw / "notice.log").write_text(
        json.dumps({"ts": 1005.0, "uid": "C2", "note": "NDR::PortScan"}) + "\n",
        encoding="utf-8",
    )
    labels = _labels(
        tmp_path / "labels.json",
        _run("run-a", "1970-01-01T00:16:40Z", "1970-01-01T00:17:40Z"),
    )

    out = prepare_lab_v3([raw], labels, tmp_path / "lab-v3")

    events = _read_lines(out[0] / "notice.jsonl")
    assert [event["ts"] for event in events] == [1005.0]
    assert events[0]["note"] == "NDR::PortScan"


def test_prepare_lab_v3_requires_conn_events(tmp_path: Path) -> None:
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / "dns.log").write_text(
        json.dumps({"ts": 1000.0, "uid": "D1", "query": "a.example"}) + "\n",
        encoding="utf-8",
    )
    labels = _labels(
        tmp_path / "labels.json",
        _run("run-a", "1970-01-01T00:16:40Z", "1970-01-01T00:17:40Z"),
    )

    with pytest.raises(ValueError, match="conn.jsonl"):
        prepare_lab_v3([raw], labels, tmp_path / "lab-v3")


SURICATA_YAML = (
    "default-rule-path: /var/lib/suricata/rules\n"
    "rule-files:\n"
    "  - suricata.rules\n"
)
SURICATA_RULE = 'alert ip any any -> any any (msg:"lab"; sid:1;)\n'


def _site(tmp_path: Path) -> Path:
    site = tmp_path / "site"
    site.mkdir()
    (site / "local.zeek").write_text("# lab site policy\n", encoding="utf-8")
    (site / "suricata.yaml").write_text(SURICATA_YAML, encoding="utf-8")
    return site


def _rules(tmp_path: Path, content: str | None = SURICATA_RULE) -> Path:
    rules = tmp_path / "rules"
    rules.mkdir()
    if content is not None:
        (rules / "suricata.rules").write_text(content, encoding="utf-8")
    return rules


def test_replay_capture_runs_pinned_zeek_then_suricata(tmp_path: Path) -> None:
    pcap = tmp_path / "lab.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    site = _site(tmp_path)
    rules = _rules(tmp_path)
    raw = tmp_path / "raw"
    runner = _Runner()

    result = replay_capture(
        pcap, raw, site_dir=site, rules_dir=rules, runner=runner
    )

    assert result == raw
    assert raw.is_dir()
    zeek_cmd, suricata_cmd = runner.cmds
    assert ZEEK_VERSION in " ".join(zeek_cmd)
    assert "zeek/zeek:9.0.1" in zeek_cmd
    assert f"{pcap.parent.resolve()}:/in:ro" in zeek_cmd
    assert f"{site.resolve()}:/usr/local/zeek/share/zeek/site:ro" in zeek_cmd
    assert f"{raw.resolve()}:/out" in zeek_cmd
    # Offloaded capture checksums must not suppress Zeek's protocol logs.
    assert "-C" in zeek_cmd
    assert zeek_cmd[zeek_cmd.index("-r") + 1] == "/in/lab.pcap"
    assert "LogAscii::use_json=T" in zeek_cmd
    # Standalone Zeek does not auto-load local.zeek, so replay passes it.
    assert zeek_cmd[-1] == "/usr/local/zeek/share/zeek/site/local.zeek"

    assert SURICATA_IMAGE in suricata_cmd
    assert f"{pcap.parent.resolve()}:/in:ro" in suricata_cmd
    assert f"{site.resolve()}:/site:ro" in suricata_cmd
    assert f"{rules.resolve()}:/var/lib/suricata/rules:ro" in suricata_cmd
    assert f"{raw.resolve()}:/out" in suricata_cmd
    log_dir = suricata_cmd.index("-l")
    assert suricata_cmd[log_dir + 1] == "/out"
    config = suricata_cmd.index("-c")
    assert suricata_cmd[config + 1] == "/site/suricata.yaml"

    for cmd in runner.cmds:
        network = cmd.index("--network")
        assert cmd[network + 1] == "none"


def test_replay_capture_requires_suricata_config(tmp_path: Path) -> None:
    pcap = tmp_path / "lab.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    site = tmp_path / "site"
    site.mkdir()
    (site / "local.zeek").write_text("# lab site policy\n", encoding="utf-8")
    rules = _rules(tmp_path)
    runner = _Runner()

    with pytest.raises(ValueError, match="suricata.yaml"):
        replay_capture(
            pcap, tmp_path / "raw", site_dir=site, rules_dir=rules, runner=runner
        )
    assert runner.cmds == []
    assert not (tmp_path / "raw").exists()


@pytest.mark.parametrize(
    "rules_content", [None, ""], ids=["missing", "empty"]
)
def test_replay_capture_requires_suricata_rules(
    tmp_path: Path, rules_content: str | None
) -> None:
    pcap = tmp_path / "lab.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    site = _site(tmp_path)
    rules = _rules(tmp_path, rules_content)
    runner = _Runner()

    with pytest.raises(ValueError, match="suricata.rules"):
        replay_capture(
            pcap, tmp_path / "raw", site_dir=site, rules_dir=rules, runner=runner
        )
    assert runner.cmds == []


def test_replay_capture_rejects_config_without_rules_path(tmp_path: Path) -> None:
    pcap = tmp_path / "lab.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    site = _site(tmp_path)
    (site / "suricata.yaml").write_text("outputs: []\n", encoding="utf-8")
    rules = _rules(tmp_path)
    runner = _Runner()

    with pytest.raises(ValueError, match="/var/lib/suricata/rules/suricata.rules"):
        replay_capture(
            pcap, tmp_path / "raw", site_dir=site, rules_dir=rules, runner=runner
        )
    assert runner.cmds == []


def test_replay_capture_reports_docker_failure(tmp_path: Path) -> None:
    pcap = tmp_path / "lab.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    site = _site(tmp_path)
    rules = _rules(tmp_path)
    runner = _Runner(returncode=2)

    with pytest.raises(RuntimeError, match="zeek"):
        replay_capture(
            pcap, tmp_path / "raw", site_dir=site, rules_dir=rules, runner=runner
        )


def test_write_replay_manifest_records_pinned_inputs(tmp_path: Path) -> None:
    raw = tmp_path / "raw"
    raw.mkdir()

    path = write_replay_manifest(
        raw,
        zeek_version="9.0.1",
        zeek_image="zeek/zeek@sha256:cafe",
        site_commit="abc1234",
        suricata_image="jasonish/suricata@sha256:deadbeef",
        rules_sha256="0" * 64,
    )

    assert path == raw / "replay.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["zeek_version"] == "9.0.1"
    assert data["zeek_image"] == "zeek/zeek@sha256:cafe"
    assert data["site_commit"] == "abc1234"
    assert data["suricata_image"] == "jasonish/suricata@sha256:deadbeef"
    assert data["rules_sha256"] == "0" * 64
    assert data["created_at"]


def test_resolve_image_digest_prefers_repo_digest(tmp_path: Path) -> None:
    runner = _Runner(stdout="jasonish/suricata@sha256:deadbeef\n")

    assert (
        resolve_image_digest(SURICATA_IMAGE, runner=runner)
        == "jasonish/suricata@sha256:deadbeef"
    )
    assert runner.cmds[0][:4] == ["docker", "image", "inspect", "--format"]

    failing = _Runner(returncode=1)
    assert resolve_image_digest(SURICATA_IMAGE, runner=failing) == SURICATA_IMAGE

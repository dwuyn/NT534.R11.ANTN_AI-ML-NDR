from __future__ import annotations

import csv
import json
import re
from pathlib import Path

import pytest

from ndr.datasets import (
    _attack_intervals,
    _attack_windows,
    _auth_group_max,
    _benign_blocks,
    _block_has_auth,
    _blocks,
    _bot_runs,
    _cic_labels,
    _materialize_one,
    _portscan_runs,
    _train_or_skip,
)
from ndr.beacon.train import train_beacon
from ndr.brute.train import train_brute
from ndr.features.calibration import InsufficientBenignWindows
from ndr.synth.beacon import generate_beacon_corpus
from ndr.synth.brute import generate_brute_corpus


def _labels() -> list[dict]:
    return [
        {
            "ts": 1000.0 + index * 10,
            "label": "ftp-patator",
            "src": "205.174.165.73",
            "dst": "205.174.165.68",
        }
        for index in range(6)
    ] + [
        {
            "ts": 2000.0 + index * 10,
            "label": "ssh-patator",
            "src": "205.174.165.73",
            "dst": "205.174.165.68",
        }
        for index in range(6)
    ]


def test_cic_label_parsing(tmp_path: Path) -> None:
    path = tmp_path / "labels.csv"
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["Timestamp", "Label", "Source IP", "Destination IP"],
        )
        writer.writeheader()
        writer.writerow(
            {
                "Timestamp": "04/07/2017 09:20:00",
                "Label": "FTP-Patator",
                "Source IP": "205.174.165.73",
                "Destination IP": "205.174.165.68",
            }
        )
        writer.writerow(
            {
                "Timestamp": "2017-07-04 14:00",
                "Label": "BENIGN",
                "Source IP": "10.0.0.1",
                "Destination IP": "10.0.0.2",
            }
        )
        writer.writerow(
            {
                "Timestamp": "2017-07-07 15:56",
                "Label": "DDoS",
                "Source IP": "172.16.0.1",
                "Destination IP": "192.168.10.50",
            }
        )
    rows = _cic_labels([path])
    assert len(rows) == 3
    assert rows[0]["label"] == "ftp-patator"
    assert rows[1]["label"] == "benign"
    assert rows[2]["label"] == "ddos"


def test_cic_attack_and_portscan_windows() -> None:
    labels = _labels()
    ftp = _attack_windows(
        labels,
        "ftp-patator",
        "brute_force",
        "patator",
        ["TA0006"],
        ["T1110"],
        ["D3"],
    )
    ssh = _attack_windows(
        labels,
        "ssh-patator",
        "brute_force",
        "patator",
        ["TA0006"],
        ["T1110"],
        ["D3"],
    )
    assert len(ftp) == 1
    assert len(ssh) == 1
    assert ftp[0].attacker_ip == "205.174.165.73"
    assert ftp[0].expected_detection == ["D3"]

    portscan = _portscan_runs(
        [
            {
                "ts": 1000.0 + index,
                "label": "portscan",
                "src": "205.174.165.73",
                "dst": "205.174.165.68",
            }
            for index in range(100)
        ]
    )
    assert len(portscan) == 1


def test_attack_blocks_cover_the_whole_interval_with_margin() -> None:
    labels = [
        {
            "ts": 1000.0 + index * 60,
            "label": "portscan",
            "src": "205.174.165.73",
            "dst": "205.174.165.68",
        }
        for index in range(150)  # 2.5 h of scan traffic
    ]
    runs = _portscan_runs(labels)

    assert len(runs) == 2
    spans = [
        (run.end_ts - run.start_ts).total_seconds() for run in runs
    ]
    assert all(span >= 3600 for span in spans)
    starts = sorted(run.start_ts for run in runs)
    assert (starts[1] - starts[0]).total_seconds() == pytest.approx(spans[0])


def test_blocks_are_contiguous_and_keep_an_hour_minimum() -> None:
    blocks = _blocks(0.0, 2 * 3600 + 600.0, 3600)

    assert [(end - start) for start, end in blocks] == [3600.0, 4200.0]
    for (_, end), (start, _) in zip(blocks, blocks[1:]):
        assert end == start


def test_cic_bot_runs_require_six_groups() -> None:
    labels = []
    for group in range(6):
        for index in range(10):
            labels.append(
                {
                    "ts": 1000.0 + group * 1000 + index,
                    "label": "bot",
                    "src": f"192.168.10.{group + 1}",
                    "dst": "203.0.113.5",
                }
            )
    runs = _bot_runs(labels)
    assert len(runs) == 6
    assert all(run.attacker_ip.startswith("192.168.10.") for run in runs)


def test_train_or_skip_brute_reports_resolution_skip(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    generate_brute_corpus(runs_dir / "d3", seed=7)  # 6 benign + 6 attack

    model, entry = _train_or_skip(
        runs_dir / "d3",
        tmp_path / "models" / "brute",
        train_brute,
        min_events=3,
    )

    assert model is None
    assert entry["status"] == "skipped"
    match = re.fullmatch(
        r"insufficient benign windows for calibration: (\d+) < (\d+)",
        entry["reason"],
    )
    assert match, entry["reason"]
    got, need = int(match.group(1)), int(match.group(2))
    assert got < need
    assert not (tmp_path / "models" / "brute").exists()


def test_train_or_skip_beacon_skips_below_component_floor(
    tmp_path: Path,
) -> None:
    runs_dir = tmp_path / "runs"
    generate_beacon_corpus(runs_dir / "d5", seed=7)  # 8 h benign corpus

    model, entry = _train_or_skip(
        runs_dir / "d5",
        tmp_path / "models" / "beacon",
        train_beacon,
        seed=7,
    )

    assert model is None
    assert entry["status"] == "skipped"
    match = re.fullmatch(
        r"insufficient benign windows for calibration: (\d+) < (\d+)",
        entry["reason"],
    )
    assert match, entry["reason"]
    assert int(match.group(1)) < int(match.group(2))
    assert not (tmp_path / "models" / "beacon").exists()


def test_train_or_skip_brute_propagates_corpus_errors(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    (runs_dir / "d3").mkdir(parents=True)

    with pytest.raises(ValueError, match="no run.json") as info:
        _train_or_skip(
            runs_dir / "d3",
            tmp_path / "models" / "brute",
            train_brute,
            min_events=3,
        )
    assert not isinstance(info.value, InsufficientBenignWindows)


def test_attack_intervals_include_every_attack_label() -> None:
    labels = [
        {"ts": 100.0, "label": "benign", "src": "", "dst": ""},
        {"ts": 7200.0, "label": "ddos", "src": "", "dst": ""},
        {"ts": 9000.0, "label": "ddos", "src": "", "dst": ""},
    ]
    assert _attack_intervals(labels) == [(7200.0, 9000.0)]


def test_benign_blocks_remove_unlisted_attack_time_with_guard() -> None:
    labels = [
        {"ts": 100.0 + index, "label": "benign", "src": "", "dst": ""}
        for index in range(0, 6 * 3600, 60)
    ]
    labels.extend(
        [
            {"ts": 7200.0, "label": "ddos", "src": "", "dst": ""},
            {"ts": 9000.0, "label": "ddos", "src": "", "dst": ""},
        ]
    )
    blocks = _benign_blocks(labels, (0.0, 6 * 3600.0))

    assert blocks
    for start, end in blocks:
        assert end - start >= 3600
        assert end <= 7200.0 - 900.0 or start >= 9000.0 + 900.0


def test_portscan_attacker_uses_labels_not_busiest_host(
    tmp_path: Path,
) -> None:
    raw = tmp_path / "raw"
    raw.mkdir()
    rows = []
    for port in range(20):
        rows.append(
            {
                "ts": 1000.0 + port,
                "uid": f"scan{port}",
                "id.orig_h": "172.16.0.1",
                "id.orig_p": 40000,
                "id.resp_h": "192.168.10.50",
                "id.resp_p": port,
                "proto": "tcp",
            }
        )
    for index in range(100):
        rows.append(
            {
                "ts": 1000.0 + index * 0.01,
                "uid": f"busy{index}",
                "id.orig_h": "192.168.10.8",
                "id.orig_p": 50000,
                "id.resp_h": "192.168.10.50",
                "id.resp_p": 80,
                "proto": "tcp",
            }
        )
    (raw / "conn.log").write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows),
        encoding="utf-8",
    )
    labels = [
        {
            "ts": 1000.0 + index,
            "label": "portscan",
            "src": "172.16.0.1",
            "dst": "192.168.10.50",
        }
        for index in range(20)
    ]
    run = _portscan_runs(labels)[0]
    run_dir = _materialize_one(raw, run, tmp_path / "out")
    manifest = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))

    assert manifest["attacker_ip"] == "172.16.0.1"


def test_auth_block_requires_a_full_bucket(tmp_path: Path) -> None:
    raw = tmp_path / "raw"
    raw.mkdir()
    rows = [
        {
            "ts": 1000.0 + index,
            "uid": f"a{index}",
            "id.orig_h": "10.0.0.1",
            "id.orig_p": 40000,
            "id.resp_h": "10.0.0.2",
            "id.resp_p": 22,
            "proto": "tcp",
        }
        for index in range(3)
    ]
    (raw / "ssh.log").write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows),
        encoding="utf-8",
    )
    maxima = _auth_group_max(raw)

    assert _block_has_auth((900.0, 1800.0), maxima)
    # The 900 s bucket is not fully inside a block starting at 1200 s.
    assert not _block_has_auth((1200.0, 2400.0), maxima)

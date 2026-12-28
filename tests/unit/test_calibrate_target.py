from __future__ import annotations

import argparse
import gzip
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))

from calibrate_target import (
    benign_blocks,
    benign_run,
    collect_logs,
    parse_range,
    read_attacks,
    reject_overlaps,
    verdict,
)


def _attacks(tmp_path: Path, *rows: str) -> Path:
    path = tmp_path / "attacks.csv"
    path.write_text("\n".join(["detector,source,start,end", *rows]) + "\n")
    return path


def test_rotated_logs_are_joined_and_text_summaries_ignored(tmp_path: Path) -> None:
    start, end = parse_range("2027-01-02T00:00+00:00/2027-01-02T06:00+00:00")
    inside, outside = start.timestamp() + 60, end.timestamp()
    day = tmp_path / "logs" / "2027-01-02"
    day.mkdir(parents=True)
    with gzip.open(day / "conn.00:00:00-01:00:00.log.gz", "wt") as handle:
        handle.write(json.dumps({"ts": inside, "uid": "A"}) + "\n")
        handle.write(json.dumps({"ts": outside, "uid": "B"}))
    (day / "conn.log").write_text(json.dumps({"ts": inside + 1, "uid": "C"}))
    (day / "conn-summary.00:00:00-01:00:00.log").write_text(">== Total ===\n")

    collect_logs(tmp_path / "logs", [benign_run("b", start, end)], tmp_path / "raw")

    lines = (tmp_path / "raw" / "conn.log").read_text().splitlines()
    assert {json.loads(line)["uid"] for line in lines} == {"A", "C"}


def test_attack_inside_benign_time_is_refused(tmp_path: Path) -> None:
    blocks = benign_blocks([parse_range("2027-01-02T00:00+07:00/2027-01-03T00:00+07:00")])
    touching = "D2,192.168.217.132,2027-01-03T00:04+07:00,2027-01-03T00:10+07:00"
    clear = "D2,192.168.217.132,2027-01-03T00:05+07:00,2027-01-03T00:10+07:00"

    with pytest.raises(ValueError, match="overlap"):
        reject_overlaps([*blocks, *read_attacks(_attacks(tmp_path, touching))])
    reject_overlaps([*blocks, *read_attacks(_attacks(tmp_path, clear))])


def test_times_without_a_zone_are_refused() -> None:
    with pytest.raises(argparse.ArgumentTypeError, match="time zone"):
        parse_range("2027-01-02T00:00/2027-01-03T00:00")


@pytest.mark.parametrize(
    ("fp_count", "recall", "reason"),
    [
        (2, [3, 3], None),
        (3, [3, 3], "3 false alerts"),
        (0, [2, 3], "detected 2/3"),
        (0, [0, 0], "no attack"),
    ],
)
def test_verdict_needs_every_attack_within_the_budget(fp_count, recall, reason) -> None:
    got = verdict({"fp_count": fp_count, "days": 2.0, "recall": recall}, budget=1.0)
    assert got is None if reason is None else reason in got

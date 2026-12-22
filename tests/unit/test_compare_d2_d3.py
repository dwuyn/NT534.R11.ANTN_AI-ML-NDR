from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from ndr.contracts import GroundTruthRun
from ndr.eval_lab import _Run


def _run(run_id, start, end, *, source="public", group=None):
    epoch = datetime(2024, 1, 1, tzinfo=UTC)
    return _Run(
        GroundTruthRun(
            run_id=run_id,
            scenario="fixture",
            kind="benign",
            variant="benign",
            source=source,
            tool="fixture",
            cv_group=group,
            start_ts=epoch + timedelta(seconds=start),
            end_ts=epoch + timedelta(seconds=end),
        ),
        Path(run_id),
    )


def test_refuses_overlapping_corpus_intervals_across_roles():
    from scripts.compare_d2_d3 import validate_partitions

    with pytest.raises(ValueError, match="overlap"):
        validate_partitions(
            {"train": [_run("a", 0, 80)], "report": [_run("b", 20, 40)]}
        )


def test_refuses_two_slices_of_one_public_capture_across_roles():
    from scripts.compare_d2_d3 import validate_partitions

    with pytest.raises(ValueError, match="capture"):
        validate_partitions(
            {
                "train": [_run("a", 0, 20, group="same-capture")],
                "report": [_run("b", 40, 60, group="same-capture")],
            }
        )


def test_accepts_adjacent_intervals_and_concurrent_distinct_sources():
    from scripts.compare_d2_d3 import validate_partitions

    validate_partitions(
        {
            "train": [_run("a", 0, 20)],
            "report": [_run("b", 20, 60), _run("c", 5, 10, source="other")],
        }
    )

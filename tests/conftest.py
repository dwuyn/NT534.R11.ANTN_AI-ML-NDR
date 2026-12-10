from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pytest

from ndr.prelab import run_prelab


@dataclass(frozen=True)
class PrelabRun:
    """Reusable output of one synthetic pre-lab pipeline run."""

    workdir: Path
    summary: dict


@pytest.fixture(scope="session")
def prelab_run(tmp_path_factory: pytest.TempPathFactory) -> PrelabRun:
    """Run the pre-lab pipeline once and share it across integration tests."""

    workdir = tmp_path_factory.mktemp("prelab")
    return PrelabRun(workdir=workdir, summary=run_prelab(workdir, seed=42))

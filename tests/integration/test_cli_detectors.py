from __future__ import annotations

from pathlib import Path

from ndr.cli import main


def test_scan_train_and_demo_cli(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)

    assert (
        main(
            [
                "scan-synth",
                "--out",
                "synth",
                "--benign-runs",
                "8",
                "--attack-runs",
                "6",
                "--seed",
                "7",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "scan-train",
                "--input",
                "synth",
                "--out",
                "model",
                "--target-fp-per-day",
                "50",
            ]
        )
        == 0
    )
    assert (tmp_path / "model" / "metadata.json").is_file()

    assert main(["scan-demo", "--workdir", "demo", "--seed", "7"]) == 0
    assert (tmp_path / "demo" / "report.md").is_file()


def test_brute_train_and_demo_cli(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)

    assert (
        main(
            [
                "brute-synth",
                "--out",
                "synth",
                "--benign-runs",
                "18",
                "--attack-runs",
                "6",
                "--seed",
                "7",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "brute-train",
                "--input",
                "synth",
                "--out",
                "model",
                "--target-fp-per-day",
                "50",
            ]
        )
        == 0
    )
    assert (tmp_path / "model" / "metadata.json").is_file()

    assert main(["brute-demo", "--workdir", "demo", "--seed", "7"]) == 0
    assert (tmp_path / "demo" / "report.md").is_file()

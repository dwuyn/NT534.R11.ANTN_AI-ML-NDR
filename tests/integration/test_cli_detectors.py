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


def test_infer_rejects_window_span_not_matching_minutes(
    tmp_path: Path, capsys
) -> None:
    code = main(
        [
            "infer",
            "--raw",
            str(tmp_path / "raw"),
            "--models",
            str(tmp_path / "models"),
            "--workdir",
            str(tmp_path / "out"),
            "--window-start",
            "2026-11-20T10:00:00+00:00",
            "--window-end",
            "2026-11-20T10:20:00+00:00",
        ]
    )
    assert code == 1
    assert "window span must equal --window-minutes" in capsys.readouterr().err


def test_infer_rejects_unaligned_window(
    tmp_path: Path, capsys
) -> None:
    code = main(
        [
            "infer",
            "--raw",
            str(tmp_path / "raw"),
            "--models",
            str(tmp_path / "models"),
            "--workdir",
            str(tmp_path / "out"),
            "--window-start",
            "2026-11-20T10:01:00+00:00",
            "--window-end",
            "2026-11-20T10:11:00+00:00",
        ]
    )
    assert code == 1
    assert "aligned to 600 seconds" in capsys.readouterr().err

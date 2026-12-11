"""Replay a pcap through pinned Zeek and Suricata and prepare lab-v3 runs."""

from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path

from ndr.lab import load_lab_manifest, prepare_lab_runs

ZEEK_VERSION = "9.0.1"
ZEEK_IMAGE = f"zeek/zeek:{ZEEK_VERSION}"
SURICATA_IMAGE = "jasonish/suricata:8.0"
ZEEK_SITE_PATH = "/usr/local/zeek/share/zeek/site"
SURICATA_SITE_PATH = "/site"
REPLAY_MANIFEST = "replay.json"

Runner = Callable[..., subprocess.CompletedProcess]


def _run_docker(
    cmd: list[str], *, runner: Runner | None, label: str
) -> None:
    completed = (runner or subprocess.run)(
        cmd, check=False, capture_output=True, text=True
    )
    if completed.returncode != 0:
        stderr = (completed.stderr or "").strip()
        raise RuntimeError(
            f"{label} replay failed with exit {completed.returncode}: {stderr}"
        )


def replay_capture(
    pcap: Path,
    raw_out: Path,
    *,
    site_dir: Path,
    docker: str = "docker",
    runner: Runner | None = None,
) -> Path:
    """Replay ``pcap`` through pinned Zeek and Suricata into ``raw_out``.

    Both containers run without network access. Zeek's site directory is
    mounted in place of the image's ``site`` package (so ``local.zeek`` and
    its relative ``@load`` scripts resolve), while Suricata gets the same
    directory at ``/site`` for its optional ``suricata.yaml``. Suricata
    writes ``eve.json`` directly into ``raw_out`` so the prepared-run adapter
    finds it by root/filename. ``runner`` is injectable for tests.
    """

    pcap = Path(pcap)
    raw_out = Path(raw_out)
    site_dir = Path(site_dir)
    if not pcap.is_file():
        raise FileNotFoundError(pcap)
    if not (site_dir / "local.zeek").is_file():
        raise FileNotFoundError(site_dir / "local.zeek")

    raw_out_abs = raw_out.resolve()
    if raw_out_abs.exists() and next(raw_out_abs.iterdir(), None) is not None:
        raise ValueError(f"{raw_out}: replay output directory must be empty")
    raw_out_abs.mkdir(parents=True, exist_ok=True)
    pcap_abs = pcap.resolve()
    site_abs = site_dir.resolve()

    zeek_cmd = [
        docker,
        "run",
        "--rm",
        "--network",
        "none",
        "--user",
        f"{os.getuid()}:{os.getgid()}",
        "-v",
        f"{pcap_abs.parent}:/in:ro",
        "-v",
        f"{site_abs}:{ZEEK_SITE_PATH}:ro",
        "-v",
        f"{raw_out_abs}:/out",
        "-w",
        "/out",
        ZEEK_IMAGE,
        "zeek",
        "-r",
        f"/in/{pcap_abs.name}",
        # The prepared-run adapter reads JSON lines, not Zeek's TSV default.
        "LogAscii::use_json=T",
        f"{ZEEK_SITE_PATH}/local.zeek",
    ]
    _run_docker(zeek_cmd, runner=runner, label="zeek")

    suricata_cmd = [
        docker,
        "run",
        "--rm",
        "--network",
        "none",
        "-v",
        f"{pcap_abs.parent}:/in:ro",
        "-v",
        f"{site_abs}:{SURICATA_SITE_PATH}:ro",
        "-v",
        f"{raw_out_abs}:/out",
        "-w",
        "/out",
        SURICATA_IMAGE,
        "-r",
        f"/in/{pcap_abs.name}",
        "-l",
        "/out",
    ]
    if (site_abs / "suricata.yaml").is_file():
        suricata_cmd += ["-c", f"{SURICATA_SITE_PATH}/suricata.yaml"]
    _run_docker(suricata_cmd, runner=runner, label="suricata")

    return raw_out


def resolve_image_digest(
    image: str, *, docker: str = "docker", runner: Runner | None = None
) -> str:
    """Return the locally resolved repo digest for ``image`` when available.

    The manifest must pin what actually ran, not only a mutable tag; when the
    digest cannot be resolved the tag reference is returned unchanged.
    """

    cmd = [docker, "image", "inspect", "--format", "{{index .RepoDigests 0}}", image]
    completed = (runner or subprocess.run)(
        cmd, check=False, capture_output=True, text=True
    )
    digest = (completed.stdout or "").strip()
    if completed.returncode != 0 or not digest:
        return image
    return digest


def write_replay_manifest(
    raw_out: Path,
    *,
    zeek_version: str,
    site_commit: str,
    suricata_image: str,
) -> Path:
    """Record the pinned replay inputs next to the raw logs."""

    raw_out = Path(raw_out)
    raw_out.mkdir(parents=True, exist_ok=True)
    manifest = {
        "zeek_version": zeek_version,
        "zeek_image": f"zeek/zeek:{zeek_version}",
        "site_commit": site_commit,
        "suricata_image": suricata_image,
        "created_at": datetime.now(UTC).isoformat(),
    }
    path = raw_out / REPLAY_MANIFEST
    path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return path


def prepare_lab_v3(
    raw_roots: Sequence[Path], labels: Path, out_dir: Path
) -> list[Path]:
    """Slice replayed raw logs into lab-v3 run directories.

    Every run needs connection events: a window holding only side-channel
    logs (e.g. a stray notice) is not a usable lab-v3 run.
    """

    runs = load_lab_manifest(Path(labels))
    paths = prepare_lab_runs(
        [Path(root) for root in raw_roots], runs, Path(out_dir)
    )
    for path in paths:
        conn = path / "conn.jsonl"
        if not conn.is_file() or conn.stat().st_size == 0:
            raise ValueError(f"{path}: missing conn.jsonl events for a lab-v3 run")
    return paths

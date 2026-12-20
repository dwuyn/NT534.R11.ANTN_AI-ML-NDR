"""Batch and stream paths must produce the same detections for the same logs.

``ndr infer`` scores a prepared run directory with :func:`ndr.runtime.run_infer`;
the streaming worker scores the same records through the live batching and
windowing path.  This test records one run, scores it both ways — no Redis and
no Elasticsearch — and compares the detections keyed by rule, D5 level,
entity and window.
"""

from __future__ import annotations

import hashlib
import json
import math
import random
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from ndr.anomaly.train import train
from ndr.beacon.train import train_beacon
from ndr.brute.train import train_brute
from ndr.contracts import DetectionEvent, GroundTruthRun
from ndr.dns.train import train_dns
from ndr.elk import ElkConfig
from ndr.lab import train_lab_detector
from ndr.lateral.train import train_lateral
from ndr.malware.train import train_malware
from ndr.risk.engine import load_detections
from ndr.runtime import DETECTOR_KEYS, run_infer
from ndr.scan.train import train_scan
from ndr.splits import ordered_split
from ndr.stream.worker import (
    LOG_TYPE_KEY,
    StreamConfig,
    _StreamProcessor,
    detection_level,
    load_models,
    score_stream,
)
from ndr.synth.beacon import generate_beacon_corpus
from ndr.synth.brute import generate_brute_corpus
from ndr.synth.dns import generate_dns_corpus
from ndr.synth.generate import (
    D1_BENIGN_RUNS,
    generate,
    make_conn_obj,
    write_run,
)
from ndr.synth.lateral import generate_lateral_corpus
from ndr.synth.malware import generate_malware_corpus
from ndr.synth.scan import generate_scan_corpus

# 2027-01-15T08:00:00Z, aligned to 600 s so every window boundary is fixed.
BASE_TS = 1_800_000_000.0
SYNTH_FP_PER_DAY = 1_000_000.0


def _write_checksums(root: Path) -> None:
    lines = []
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.name != "SHA256SUMS":
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            lines.append(f"{digest}  {path.relative_to(root).as_posix()}")
    (root / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _mark_target_calibration(root: Path) -> None:
    for metadata_path in sorted(root.glob("*/metadata.json")):
        data = json.loads(metadata_path.read_text(encoding="utf-8"))
        data["calibration_source"] = "target"
        training = data.setdefault("training", {})
        training["calibration_source"] = "target"
        metadata_path.write_text(json.dumps(data), encoding="utf-8")


@pytest.fixture(scope="session")
def target_model_root(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A deployment-shaped model root trained on tiny current-version corpora.

    The real deploy root is trained on the lab corpus and recalibrated on the
    target network; this fixture trains the same code paths on minimal
    synthetic corpora so every detector's artifacts exist, then records the
    ``target`` calibration source and a fresh ``SHA256SUMS`` the guard checks.
    """

    base = tmp_path_factory.mktemp("stream-parity-models")
    corpora = base / "corpora"
    root = base / "models"
    root.mkdir()

    generate(
        out_dir=corpora / "d1",
        seed=7,
        benign_runs=D1_BENIGN_RUNS,
        attack_runs=4,
    )
    train(ordered_split(corpora / "d1"), root / "anomaly", seed=7, fp_budget_per_day=5.0)

    generate_scan_corpus(out_dir=corpora / "d2", seed=7, benign_runs=8)
    train_scan(
        ordered_split(corpora / "d2"),
        root / "scan",
        fp_budget_per_day=SYNTH_FP_PER_DAY,
    )

    generate_brute_corpus(out_dir=corpora / "d3", seed=7, benign_runs=18)
    train_brute(
        ordered_split(corpora / "d3"),
        root / "brute",
        fp_budget_per_day=SYNTH_FP_PER_DAY,
    )

    generate_malware_corpus(out_dir=corpora / "d4", seed=7, benign_runs=18)
    train_malware(
        ordered_split(corpora / "d4"),
        root / "malware",
        fp_budget_per_day=SYNTH_FP_PER_DAY,
    )

    generate_beacon_corpus(out_dir=corpora / "d5", seed=7, benign_runs=16)
    train_beacon(
        ordered_split(corpora / "d5"),
        root / "beacon",
        fp_budget_per_day=SYNTH_FP_PER_DAY,
    )

    generate_lateral_corpus(
        out_dir=corpora / "d6", seed=7, benign_runs=16, attack_runs=6
    )
    train_lateral(
        ordered_split(corpora / "d6"),
        root / "lateral",
        fp_budget_per_day=SYNTH_FP_PER_DAY,
    )

    generate_dns_corpus(out_dir=corpora / "d7", seed=7, benign_runs=20)
    train_dns(
        ordered_split(corpora / "d7"),
        root / "dns",
        fp_budget_per_day=SYNTH_FP_PER_DAY,
    )

    _mark_target_calibration(root)
    _write_checksums(root)
    return root


@pytest.fixture(scope="session")
def target_models(target_model_root: Path) -> dict[str, Path]:
    return load_models(target_model_root)


@pytest.fixture(scope="session")
def two_component_root(
    tmp_path_factory: pytest.TempPathFactory,
) -> Path:
    """A deployment-shaped root holding the lab's D2/D5 two-component dirs.

    The lab trains through :func:`ndr.lab.train_lab_detector`; this fixture
    runs that same path on the synthetic corpora and then applies the target
    calibration mark and checksums the worker guard requires, so the parity
    comparison exercises the two-component scorer instead of the legacy
    single-component one.
    """

    base = tmp_path_factory.mktemp("stream-parity-two-component")
    corpora = base / "corpora"
    root = base / "models"
    root.mkdir()
    generate_scan_corpus(out_dir=corpora / "d2", seed=7, benign_runs=8)
    train_lab_detector(
        "D2",
        ordered_split(corpora / "d2"),
        root / "scan",
        fp_budget_per_day=SYNTH_FP_PER_DAY,
    )
    generate_beacon_corpus(out_dir=corpora / "d5", seed=7, benign_runs=8)
    train_lab_detector(
        "D5",
        ordered_split(corpora / "d5"),
        root / "beacon",
        fp_budget_per_day=SYNTH_FP_PER_DAY,
    )
    _mark_target_calibration(root)
    _write_checksums(root)
    return root


@pytest.fixture(scope="session")
def two_component_models(two_component_root: Path) -> dict[str, Path]:
    return load_models(two_component_root)


def _conn(
    ts: float,
    uid: str,
    src: str,
    dst: str,
    port: int,
    service: str,
    *,
    state: str = "SF",
) -> dict:
    return {
        "ts": ts,
        "uid": uid,
        "id": {
            "orig_h": src,
            "orig_p": 49152,
            "resp_h": dst,
            "resp_p": port,
        },
        "proto": "tcp",
        "service": service,
        "duration": 0.2,
        "orig_bytes": 300,
        "resp_bytes": 600,
        "orig_pkts": 2,
        "resp_pkts": 3,
        "conn_state": state,
    }


def _recorded_run(base: Path) -> Path:
    run_dir = base / "runs" / "recorded-1"
    run_dir.mkdir(parents=True)
    events: dict[str, list[dict]] = {
        name: []
        for name in (
            "conn",
            "dns",
            "http",
            "ssh",
            "ftp",
            "files",
            "ssl",
            "smb_mapping",
            "smb_files",
            "dce_rpc",
            "notice",
            "eve",
            "intel",
        )
    }

    for index in range(12):
        events["conn"].append(
            _conn(
                BASE_TS + 20 + index * 10,
                f"C{index}",
                "10.77.0.11",
                "10.77.0.10",
                22,
                "ssh",
            )
        )
    for index in range(6):
        events["conn"].append(
            _conn(
                BASE_TS + 40 + index * 30,
                f"S{index}",
                "10.77.0.12",
                "10.77.0.40",
                445,
                "smb",
            )
        )
    for index in range(10):
        events["conn"].append(
            _conn(
                BASE_TS + 420 + index * 15,
                f"W{index}",
                "10.77.0.13",
                "198.51.100.5",
                443,
                "https",
            )
        )
    for index in range(5):
        events["conn"].append(
            _conn(
                BASE_TS + 620 + index * 10,
                f"L{index}",
                "10.77.0.11",
                "10.77.0.10",
                22,
                "ssh",
            )
        )

    for index in range(8):
        events["ssh"].append(
            {
                "ts": BASE_TS + 30 + index * 20,
                "uid": f"SSH{index}",
                "id": {
                    "orig_h": "10.77.0.11",
                    "orig_p": 51000 + index,
                    "resp_h": "10.77.0.10",
                    "resp_p": 22,
                },
                "auth_success": False,
                "auth_attempts": 1,
                "client": "SSH-2.0-libssh",
            }
        )

    for index in range(12):
        events["dns"].append(
            {
                "ts": BASE_TS + 50 + index * 10,
                "uid": f"D{index}",
                "id": {
                    "orig_h": "10.77.0.11",
                    "orig_p": 53000 + index,
                    "resp_h": "10.77.0.30",
                    "resp_p": 53,
                },
                "proto": "udp",
                "query": f"{index}.exfil.lab",
                "qtype_name": "TXT",
                "rcode_name": "NOERROR",
                "answers": ["192.0.2.1"],
            }
        )

    for index, offset in enumerate((210, 260, 310)):
        events["http"].append(
            {
                "ts": BASE_TS + offset,
                "uid": f"H{index}",
                "id": {
                    "orig_h": "10.77.0.13",
                    "orig_p": 52000 + index,
                    "resp_h": "198.51.100.7",
                    "resp_p": 80,
                },
                "method": "GET",
                "host": "cdn.example.com",
                "uri": "/file.bin",
                "status_code": 200,
                "user_agent": "curl/8.0",
                "resp_body_len": 4096,
                "resp_fuids": ["F1"],
                "resp_mime_types": ["application/octet-stream"],
            }
        )

    events["files"].append(
        {
            "ts": BASE_TS + 210,
            "fuid": "F1",
            "tx_hosts": ["198.51.100.7"],
            "rx_hosts": ["10.77.0.13"],
            "source": "HTTP",
            "filename": "file.bin",
            "mime_type": "application/octet-stream",
            "seen_bytes": 4096,
            "total_bytes": 4096,
            "md5": "0" * 32,
            "sha1": "0" * 40,
            "sha256": "0" * 64,
        }
    )
    events["ssl"].append(
        {
            "ts": BASE_TS + 210,
            "uid": "H0",
            "id": {
                "orig_h": "10.77.0.13",
                "orig_p": 52000,
                "resp_h": "198.51.100.7",
                "resp_p": 80,
            },
            "ja3": "deadbeef",
            "server_name": "cdn.example.com",
        }
    )

    for index in range(5):
        events["smb_mapping"].append(
            {
                "ts": BASE_TS + 200 + index * 40,
                "uid": f"SMB{index}",
                "id": {
                    "orig_h": "10.77.0.12",
                    "orig_p": 54000 + index,
                    "resp_h": "10.77.0.40",
                    "resp_p": 445,
                },
                "path": "\\\\10.77.0.40\\ADMIN$",
                "service": "ADMIN$",
            }
        )
    events["smb_files"].append(
        {
            "ts": BASE_TS + 240,
            "uid": "SMBFILE0",
            "id": {
                "orig_h": "10.77.0.12",
                "orig_p": 54010,
                "resp_h": "10.77.0.40",
                "resp_p": 445,
            },
            "action": "SMB_FILE_WRITE",
            "path": "\\\\10.77.0.40\\ADMIN$\\a.exe",
            "name": "a.exe",
            "size": 1234,
        }
    )

    events["notice"].append(
        {
            "ts": BASE_TS + 100,
            "src": "10.77.0.11",
            "note": "NDR::Port_Scan",
            "sub": "scan from 10.77.0.11",
        }
    )
    events["eve"].append(
        {
            "ts": BASE_TS + 110,
            "timestamp": datetime.fromtimestamp(
                BASE_TS + 110, tz=UTC
            ).isoformat(),
            "event_type": "alert",
            "src_ip": "10.77.0.11",
            "dest_ip": "10.77.0.10",
            "alert": {
                "signature_id": 9000001,
                "category": "Attempted Administrator Privilege Gain",
                "severity": 1,
            },
        }
    )

    for name, records in events.items():
        records.sort(key=lambda record: record["ts"])
        with (run_dir / f"{name}.jsonl").open("w", encoding="utf-8") as handle:
            for record in records:
                handle.write(json.dumps(record, sort_keys=True) + "\n")

    ground_truth = GroundTruthRun(
        run_id="recorded-1",
        scenario="benign",
        kind="benign",
        variant="recorded",
        start_ts=datetime.fromtimestamp(BASE_TS, tz=UTC),
        end_ts=datetime.fromtimestamp(BASE_TS + 720, tz=UTC),
        tool="parity",
        notes="recorded run for the batch/stream parity test",
    )
    (run_dir / "run.json").write_text(
        ground_truth.model_dump_json(indent=2), encoding="utf-8"
    )
    return base / "runs"


@pytest.fixture(scope="session")
def recorded_run(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return _recorded_run(tmp_path_factory.mktemp("stream-parity-run"))


#: D5's confirmed level is a 3 600 s window; the run must outlive one so the
#: comparison covers both beacon levels, not just ``suspicion``.
TWO_COMPONENT_RUN_SECONDS = 3_900.0


def _two_component_run(base: Path) -> Path:
    """Build one run carrying a D5 beacon and repeated D2 scan bursts.

    A single host pair connects to the victim every 10 s for the whole run
    (the shape the D5 attack corpus teaches), and a second host scans 120
    distinct destinations and ports in each 600 s block.  The run therefore
    closes scan windows and both beacon levels, which is what the parity
    comparison needs from a two-component model root.
    """

    rng = random.Random(11)
    beacon_src = "10.88.0.20"
    scan_src = "10.88.0.21"
    victim = "10.77.0.10"
    events: list[dict] = []
    timestamp = BASE_TS + 0.5
    while timestamp < BASE_TS + TWO_COMPONENT_RUN_SECONDS:
        events.append(
            make_conn_obj(
                timestamp,
                beacon_src,
                rng.randint(49152, 65535),
                victim,
                443,
                "ssl",
                0.2,
                1200,
                800,
                2,
                2,
                "SF",
            )
        )
        timestamp += 10.0
    for window in range(0, int(TWO_COMPONENT_RUN_SECONDS), 600):
        for index in range(120):
            events.append(
                make_conn_obj(
                    BASE_TS + window + index * 0.5,
                    scan_src,
                    rng.randint(49152, 65535),
                    f"10.77.0.{1 + index % 100}",
                    1 + index,
                    None,
                    None,
                    0,
                    0,
                    0,
                    0,
                    "S0",
                )
            )
    ground_truth = GroundTruthRun(
        run_id="two-component",
        scenario="benign",
        kind="benign",
        variant="parity",
        start_ts=datetime.fromtimestamp(BASE_TS, tz=UTC),
        end_ts=datetime.fromtimestamp(
            BASE_TS + TWO_COMPONENT_RUN_SECONDS, tz=UTC
        ),
        tool="parity",
        notes="two-component parity run",
    )
    runs_dir = base / "runs"
    write_run(runs_dir, "two-component", ground_truth, events)
    return runs_dir


@pytest.fixture(scope="session")
def two_component_run(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return _two_component_run(
        tmp_path_factory.mktemp("stream-parity-two-component-run")
    )


def _recorded_events(runs_dir: Path) -> list[dict]:
    events: list[dict] = []
    for run_dir in sorted(runs_dir.glob("*/run.json")):
        for path in sorted(run_dir.parent.glob("*.jsonl")):
            for line in path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                event = json.loads(line)
                event[LOG_TYPE_KEY] = path.stem
                events.append(event)
    events.sort(
        key=lambda event: (
            float(event["ts"]),
            str(event[LOG_TYPE_KEY]),
            str(event.get("uid", "")),
        )
    )
    return events


def _config(model_root: Path, workdir: Path) -> StreamConfig:
    return StreamConfig(
        redis_url="redis://localhost:6379/0",
        raw_list="ndr:raw",
        processing_list="ndr:processing",
        es=ElkConfig(url="https://elk:9200", api_key="parity"),
        model_root=model_root,
        batch_sec=60,
        lateness_sec=120,
        horizon_sec=21600,
        workdir=workdir,
        ml_only=False,
    )


def run_worker_in_process(
    runs_dir: Path,
    model_dirs: dict[str, Path],
    workdir: Path,
    *,
    model_root: Path,
) -> list[DetectionEvent]:
    """Feed a recorded run through the worker's in-process scoring path."""

    config = _config(model_root, workdir)
    return score_stream(
        config,
        _recorded_events(runs_dir),
        model_dirs=model_dirs,
    )


def _level(event: DetectionEvent) -> str:
    return detection_level(event) or ""


def _key(event: DetectionEvent) -> tuple:
    entity = event.entity
    return (
        event.rule.id,
        _level(event),
        entity.type,
        entity.src_ip,
        entity.dst_ip,
        entity.dst_port,
        entity.domain,
        event.window.start,
        event.window.end,
        round(event.score, 6),
        event.is_alert,
    )


def test_batch_and_stream_agree(
    tmp_path: Path,
    recorded_run: Path,
    target_models: dict[str, Path],
    target_model_root: Path,
) -> None:
    run_infer(recorded_run, tmp_path / "batch", target_models)
    batch = load_detections(tmp_path / "batch" / "detections")
    worker_events = run_worker_in_process(
        recorded_run,
        target_models,
        tmp_path / "stream",
        model_root=target_model_root,
    )

    assert batch, "the fixture run must produce detections"
    assert sorted(map(_key, batch)) == sorted(map(_key, worker_events))


def test_two_component_batch_and_stream_agree_on_d2_and_d5(
    tmp_path: Path,
    two_component_run: Path,
    two_component_models: dict[str, Path],
    two_component_root: Path,
) -> None:
    """The lab's two-component dirs must score identically in both paths.

    ``run_infer`` dispatches D2 through the flat two-component pair and D5
    through one pair per level; the worker uses the same seam, so the only
    way the sets can differ is a batching/windowing bug.
    """

    run_infer(
        two_component_run, tmp_path / "batch", two_component_models
    )
    batch = load_detections(tmp_path / "batch" / "detections")
    worker_events = run_worker_in_process(
        two_component_run,
        two_component_models,
        tmp_path / "stream",
        model_root=two_component_root,
    )

    assert batch, "the two-component run must produce detections"
    assert sorted(map(_key, batch)) == sorted(map(_key, worker_events))
    scan = [event for event in batch if event.rule.id == "NDR-ML-SCAN-001"]
    beacon = [
        event for event in batch if event.rule.id == "NDR-ML-BEACON-001"
    ]
    assert scan, "the run must close at least one D2 window"
    assert {_level(event) for event in beacon} == {
        "suspicion",
        "confirmed",
    }


def test_score_cost_at_a_one_hour_horizon(
    tmp_path: Path,
    target_models: dict[str, Path],
    target_model_root: Path,
) -> None:
    """Guard the per-batch rescoring cost on a realistic lab-shaped hour.

    The worker rescans the rolling scratch run for every closed batch, so the
    cost of one ``_score`` at the full hour is the figure Task 14 must deploy
    against.  The assertion is a generous ceiling for this workstation; the
    measured value is printed for the report.
    """

    base = 1_800_000_000.0
    events: list[dict] = []
    for host in range(10):
        src = f"10.77.0.{11 + host}"
        for second in range(0, 3600, 10):
            record = _conn(
                base + second,
                f"CONN-{host}-{second}",
                src,
                f"198.51.100.{1 + host % 4}",
                443,
                "https",
            )
            record[LOG_TYPE_KEY] = "conn"
            events.append(record)
    for client in range(10):
        src = f"10.77.0.{11 + client}"
        for second in range(0, 3600, 15):
            events.append(
                {
                    "ts": base + second,
                    "uid": f"DNS-{client}-{second}",
                    "id": {
                        "orig_h": src,
                        "orig_p": 53000,
                        "resp_h": "10.77.0.30",
                        "resp_p": 53,
                    },
                    "proto": "udp",
                    "query": f"{second}.{client}.example.com",
                    "qtype_name": "A",
                    "rcode_name": "NOERROR",
                    "answers": ["192.0.2.1"],
                    LOG_TYPE_KEY: "dns",
                }
            )
    events.sort(key=lambda event: float(event["ts"]))

    config = _config(target_model_root, tmp_path / "cost")
    processor = _StreamProcessor(config, target_models)
    try:
        processor.seed(events, now=base + 3599)
        for detector in DETECTOR_KEYS:
            processor._detector_scored[detector] = base + 3540
        started = time.perf_counter()
        processor._score(base + 3600)
        elapsed = time.perf_counter() - started
    finally:
        processor.close()

    print(f"one-hour _score: {elapsed:.3f}s over {len(events)} records")
    assert math.isfinite(elapsed)
    assert elapsed < 30.0

"""Command-line entry points for the NDR ML foundation."""

from __future__ import annotations

import argparse
import json
import logging
import shutil
import subprocess
import sys
import time
from dataclasses import asdict
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from ndr.anomaly.report import build_report
from ndr.anomaly.score import score
from ndr.anomaly.train import train
from ndr.beacon.score import score_beacon
from ndr.beacon.train import train_beacon
from ndr.brute.score import score_brute
from ndr.brute.train import train_brute
from ndr.datasets import prepare_datasets, train_datasets
from ndr.dataqc import qc_runs, write_qc
from ndr.dns.score import score_dns
from ndr.dns.train import train_dns
from ndr.contracts import GroundTruthRun
from ndr.elk import ElkConfig, export_alerts
from ndr.eval_lab import evaluate_lab
from ndr.lab import (
    LAB_RESOLVERS,
    load_lab_manifest,
    prepare_lab_runs,
    run_lab_eval,
    train_lab_models,
)
from ndr.labgen.daily import (
    LAN_HOSTS,
    build_day_manifest,
    failed_runs_from_attack_root,
    labels_from_file,
)
from ndr.labgen.day import day_start_for, run_day
from ndr.labgen.inventory import inventory
from ndr.labgen.replay import (
    SURICATA_IMAGE,
    ZEEK_IMAGE,
    ZEEK_VERSION,
    prepare_lab_v3,
    replay_capture,
    resolve_image_digest,
    sha256_file,
    write_replay_manifest,
)
from ndr.llm.eval import build_eval_alerts, evaluate_triage
from ndr.llm.provider import MockProvider, OpenAICompatibleProvider
from ndr.llm.triage import triage_alerts
from ndr.lateral.score import score_lateral
from ndr.lateral.train import train_lateral
from ndr.malware.score import score_malware
from ndr.malware.train import train_malware
from ndr.prelab import run_prelab
from ndr.reporting.model_card import write_model_card
from ndr.response.engine import ResponseSimulator, decide_response
from ndr.response.policy import ResponsePolicy, load_allowlist
from ndr.runtime import (
    ALIGNMENT_SECONDS,
    LOOKBACK_SECONDS,
    model_dirs_from_root,
    prepare_live_run,
    run_infer,
)
from ndr.risk.engine import (
    build_alerts,
    demo_enrichment,
    load_alerts,
    load_detections,
    load_enrichment,
    write_alerts,
)
from ndr.risk.report import build_risk_report
from ndr.scan.score import score_scan
from ndr.scan.train import train_scan
from ndr.splits import (
    build_lab_v3_split,
    ordered_split,
    parse_day_ranges,
    write_lab_v3_split,
)
from ndr.stream.worker import StreamConfig, run_worker
from ndr.synth.beacon import generate_beacon_corpus
from ndr.synth.brute import generate_brute_corpus
from ndr.synth.dns import generate_dns_corpus
from ndr.synth.generate import D1_BENIGN_RUNS, generate
from ndr.synth.lateral import generate_lateral_corpus
from ndr.synth.malware import generate_malware_corpus
from ndr.synth.scan import generate_scan_corpus

# Synthetic corpora span only a few hours, so demo pipelines pass an explicit
# FP budget that resolves the conformal floor there; production commands keep
# each detector's budget (D1 5, D2/D3 1, D4/D6 0.5, D7 1).
SYNTH_FP_BUDGET_PER_DAY = 50.0
# D7's guard lets more benign DNS windows through than the scan/brute guards,
# so its 60-run synthetic corpus uses F = 8 to stay under the 10 FP/day gate.
DNS_SYNTH_BENIGN_RUNS = 60
DNS_SYNTH_FP_BUDGET_PER_DAY = 8.0
# D5 combines three components with Bonferroni, so its demo corpus needs
# |B| >= 3/alpha benign calibration windows at both levels and enough benign
# days to keep measured FP/day under the 10/day gate.
BEACON_SYNTH_BENIGN_RUNS = 150
BEACON_SYNTH_FP_BUDGET_PER_DAY = 10.0


def _cmd_synth(args: argparse.Namespace) -> int:
    runs = generate(
        out_dir=Path(args.out),
        seed=args.seed,
        benign_runs=args.benign_runs,
        attack_runs=args.attack_runs,
        benign_minutes=args.benign_minutes,
    )
    print(f"generated {len(runs)} runs in {args.out}")
    return 0


def _cmd_train(args: argparse.Namespace) -> int:
    metadata = train(
        ordered_split(Path(args.input)),
        Path(args.out),
        seed=args.seed,
        fp_budget_per_day=args.target_fp_per_day,
    )
    print(f"trained {metadata.model_name} {metadata.version} in {args.out}")
    print(f"threshold={metadata.threshold:.6f} windows={metadata.training['windows']}")
    return 0


def _cmd_score(args: argparse.Namespace) -> int:
    events = score(
        input_dir=Path(args.input),
        model_dir=Path(args.model),
        out_path=Path(args.out),
    )
    alerts = sum(1 for event in events if event.is_alert)
    print(f"wrote {len(events)} detections ({alerts} alerts) to {args.out}")
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    summary = build_report(
        detections_path=Path(args.detections),
        input_dir=Path(args.input),
        out_path=Path(args.out),
    )
    print(json.dumps(summary, indent=2))
    return 0


def _cmd_beacon_synth(args: argparse.Namespace) -> int:
    runs = generate_beacon_corpus(
        out_dir=Path(args.out),
        seed=args.seed,
        benign_runs=args.benign_runs,
        attack_runs=args.attack_runs,
    )
    print(f"generated {len(runs)} beacon runs in {args.out}")
    return 0


def _cmd_beacon_train(args: argparse.Namespace) -> int:
    metadata = train_beacon(
        ordered_split(Path(args.input)),
        out_dir=Path(args.out),
        seed=args.seed,
        fp_budget_per_day=args.target_fp_per_day,
    )
    print(f"trained {metadata.model_name} {metadata.version} in {args.out}")
    for level, spec in metadata.training["levels"].items():
        print(
            f"{level}: threshold={spec['threshold']:.6f} "
            f"window={spec['window_seconds']}s "
            f"windows={spec['calibration_windows']}"
        )
    print(json.dumps(metadata.metrics, indent=2))
    return 0


def _cmd_beacon_score(args: argparse.Namespace) -> int:
    events = score_beacon(
        input_dir=Path(args.input),
        model_dir=Path(args.model),
        out_path=Path(args.out),
    )
    alerts = sum(1 for event in events if event.is_alert)
    print(f"wrote {len(events)} detections ({alerts} alerts) to {args.out}")
    return 0


def _cmd_beacon_report(args: argparse.Namespace) -> int:
    summary = build_report(
        detections_path=Path(args.detections),
        input_dir=Path(args.input),
        out_path=Path(args.out),
        title="D5 beaconing report (synthetic)",
        target_fp_per_day=args.target_fp_per_day,
    )
    print(json.dumps(summary, indent=2))
    return 0


def _cmd_beacon_demo(args: argparse.Namespace) -> int:
    workdir = Path(args.workdir)
    synthetic = workdir / "synthetic"
    model = workdir / "model"
    detections = workdir / "detections.jsonl"
    report = workdir / "report.md"

    generate_beacon_corpus(
        out_dir=synthetic, seed=args.seed, benign_runs=BEACON_SYNTH_BENIGN_RUNS
    )
    train_beacon(
        ordered_split(synthetic),
        out_dir=model,
        seed=args.seed,
        fp_budget_per_day=BEACON_SYNTH_FP_BUDGET_PER_DAY,
    )
    score_beacon(input_dir=synthetic, model_dir=model, out_path=detections)
    summary = build_report(
        detections_path=detections,
        input_dir=synthetic,
        out_path=report,
        title="D5 beaconing report (synthetic)",
        target_fp_per_day=10.0,
    )
    print(json.dumps(summary, indent=2))
    return 0


def _cmd_dns_synth(args: argparse.Namespace) -> int:
    runs = generate_dns_corpus(
        out_dir=Path(args.out),
        seed=args.seed,
        benign_runs=args.benign_runs,
        attack_runs=args.attack_runs,
    )
    print(f"generated {len(runs)} dns runs in {args.out}")
    return 0


def _cmd_dns_train(args: argparse.Namespace) -> int:
    metadata = train_dns(
        ordered_split(Path(args.input)),
        out_dir=Path(args.out),
        seed=args.seed,
        fp_budget_per_day=args.target_fp_per_day,
    )
    print(f"trained {metadata.model_name} {metadata.version} in {args.out}")
    print(
        f"threshold={metadata.threshold:.6f} "
        f"windows={metadata.training['windows']}"
    )
    print(json.dumps(metadata.metrics, indent=2))
    return 0


def _cmd_dns_score(args: argparse.Namespace) -> int:
    events = score_dns(
        input_dir=Path(args.input),
        model_dir=Path(args.model),
        out_path=Path(args.out),
    )
    alerts = sum(1 for event in events if event.is_alert)
    print(f"wrote {len(events)} detections ({alerts} alerts) to {args.out}")
    return 0


def _cmd_dns_report(args: argparse.Namespace) -> int:
    summary = build_report(
        detections_path=Path(args.detections),
        input_dir=Path(args.input),
        out_path=Path(args.out),
        title="D7 DNS tunneling report (synthetic)",
        target_fp_per_day=args.target_fp_per_day,
        run_filename="dns.jsonl",
    )
    print(json.dumps(summary, indent=2))
    return 0


def _cmd_dns_demo(args: argparse.Namespace) -> int:
    workdir = Path(args.workdir)
    synthetic = workdir / "synthetic"
    model = workdir / "model"
    detections = workdir / "detections.jsonl"
    report = workdir / "report.md"

    generate_dns_corpus(
        out_dir=synthetic, seed=args.seed, benign_runs=DNS_SYNTH_BENIGN_RUNS
    )
    train_dns(
        ordered_split(synthetic),
        out_dir=model,
        seed=args.seed,
        fp_budget_per_day=DNS_SYNTH_FP_BUDGET_PER_DAY,
    )
    score_dns(input_dir=synthetic, model_dir=model, out_path=detections)
    summary = build_report(
        detections_path=detections,
        input_dir=synthetic,
        out_path=report,
        title="D7 DNS tunneling report (synthetic)",
        target_fp_per_day=10.0,
        run_filename="dns.jsonl",
    )
    print(json.dumps(summary, indent=2))
    return 0


def _cmd_risk_build(args: argparse.Namespace) -> int:
    enrichment = (
        load_enrichment(Path(args.enrichment)) if args.enrichment else {}
    )
    detections = load_detections(Path(args.input))
    alerts = build_alerts(detections, enrichment)
    write_alerts(alerts, Path(args.out))
    print(f"wrote {len(alerts)} alerts to {args.out}")
    return 0


def _cmd_risk_report(args: argparse.Namespace) -> int:
    summary = build_risk_report(
        alerts_path=Path(args.alerts),
        input_dir=Path(args.input),
        out_path=Path(args.out),
    )
    print(json.dumps(summary, indent=2))
    return 0


def _cmd_risk_demo(args: argparse.Namespace) -> int:
    workdir = Path(args.workdir)
    detections_dir = workdir / "detections"

    generate(
        out_dir=workdir / "d1" / "synthetic",
        seed=args.seed,
        benign_runs=D1_BENIGN_RUNS,
        attack_runs=4,
        benign_minutes=60,
    )
    train(
        ordered_split(workdir / "d1" / "synthetic"),
        out_dir=workdir / "d1" / "model",
        seed=args.seed,
    )
    score(
        input_dir=workdir / "d1" / "synthetic",
        model_dir=workdir / "d1" / "model",
        out_path=detections_dir / "anomaly.jsonl",
    )

    generate_beacon_corpus(
        out_dir=workdir / "d5" / "synthetic",
        seed=args.seed,
        benign_runs=BEACON_SYNTH_BENIGN_RUNS,
    )
    train_beacon(
        ordered_split(workdir / "d5" / "synthetic"),
        out_dir=workdir / "d5" / "model",
        seed=args.seed,
        fp_budget_per_day=BEACON_SYNTH_FP_BUDGET_PER_DAY,
    )
    score_beacon(
        input_dir=workdir / "d5" / "synthetic",
        model_dir=workdir / "d5" / "model",
        out_path=detections_dir / "beacon.jsonl",
    )

    generate_dns_corpus(
        out_dir=workdir / "d7" / "synthetic",
        seed=args.seed,
        benign_runs=DNS_SYNTH_BENIGN_RUNS,
    )
    train_dns(
        ordered_split(workdir / "d7" / "synthetic"),
        out_dir=workdir / "d7" / "model",
        seed=args.seed,
        fp_budget_per_day=DNS_SYNTH_FP_BUDGET_PER_DAY,
    )
    score_dns(
        input_dir=workdir / "d7" / "synthetic",
        model_dir=workdir / "d7" / "model",
        out_path=detections_dir / "dns.jsonl",
    )

    enrichment = demo_enrichment()
    (workdir / "enrichment.json").write_text(
        json.dumps(
            {
                address: profile.model_dump()
                for address, profile in sorted(enrichment.items())
            },
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    alerts = build_alerts(load_detections(detections_dir), enrichment)
    write_alerts(alerts, workdir / "alerts.jsonl")
    summary = build_risk_report(
        alerts_path=workdir / "alerts.jsonl",
        input_dir=detections_dir,
        out_path=workdir / "report.md",
    )
    print(json.dumps(summary, indent=2))
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    workdir = Path(args.workdir)
    synthetic = workdir / "synthetic"
    model = workdir / "model"
    detections = workdir / "detections.jsonl"
    report = workdir / "report.md"

    generate(
        out_dir=synthetic,
        seed=args.seed,
        benign_runs=args.benign_runs,
        attack_runs=args.attack_runs,
        benign_minutes=args.benign_minutes,
    )
    train(ordered_split(synthetic), model, seed=args.seed)
    score(input_dir=synthetic, model_dir=model, out_path=detections)
    summary = build_report(
        detections_path=detections, input_dir=synthetic, out_path=report
    )
    print(json.dumps(summary, indent=2))
    return 0


def _llm_provider(args: argparse.Namespace) -> MockProvider | OpenAICompatibleProvider:
    if args.provider == "mock":
        return MockProvider()
    return OpenAICompatibleProvider.from_env(
        base_url=args.base_url,
        model=args.model,
        api_key=args.api_key,
        timeout=args.timeout,
        max_tokens=args.max_tokens,
        json_mode=args.json_mode,
    )


def _cmd_llm_triage(args: argparse.Namespace) -> int:
    alerts = load_alerts(Path(args.alerts))
    results = triage_alerts(
        alerts,
        _llm_provider(args),
        audit_path=Path(args.audit),
    )
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as handle:
        for result in results:
            handle.write(result.model_dump_json() + "\n")
    print(f"wrote {len(results)} triage results to {args.out}")
    return 0


def _cmd_llm_eval(args: argparse.Namespace) -> int:
    summary = evaluate_triage(build_eval_alerts(), _llm_provider(args))
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _cmd_response_sim(args: argparse.Namespace) -> int:
    alerts = load_alerts(Path(args.alerts))
    policy = ResponsePolicy(allowlist=load_allowlist(Path(args.allowlist)))
    simulator = ResponseSimulator()
    decisions = []
    recent: list[datetime] = []
    for alert in alerts:
        timestamp = alert.first_seen or alert.timestamp
        recent = [
            moment
            for moment in recent
            if 0.0 <= (timestamp - moment).total_seconds() < 60.0
        ]
        decision = decide_response(alert, policy, len(recent))
        if decision.allowed:
            recent.append(timestamp)
            simulator.apply(decision, timestamp)
        decisions.append(decision)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as handle:
        for decision in decisions:
            handle.write(json.dumps(asdict(decision), sort_keys=True) + "\n")
    simulator.write_jsonl(Path(args.audit))
    print(
        f"wrote {len(decisions)} decisions "
        f"({sum(1 for decision in decisions if decision.allowed)} allowed) to {args.out}"
    )
    return 0


def _cmd_model_card(args: argparse.Namespace) -> int:
    write_model_card(Path(args.model), Path(args.out))
    print(f"wrote model card to {args.out}")
    return 0


def _cmd_prelab_demo(args: argparse.Namespace) -> int:
    summary = run_prelab(
        Path(args.workdir),
        seed=args.seed,
        provider=_llm_provider(args),
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _cmd_lab_prep(args: argparse.Namespace) -> int:
    runs = load_lab_manifest(Path(args.manifest))
    paths = prepare_lab_runs(
        [Path(path) for path in args.raw], runs, Path(args.out)
    )
    print(f"prepared {len(paths)} lab runs in {args.out}")
    return 0


def _site_commit(site_dir: Path) -> str:
    result = subprocess.run(
        ["git", "-C", str(site_dir), "rev-parse", "HEAD"],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        return "unknown"
    return result.stdout.strip() or "unknown"


# hydra exits 1 when it completed the attempt list without finding a password.
EXIT_ONE_VARIANTS = frozenset(
    {"hydra_ssh", "hydra_ftp", "spray", "success_after_fail"}
)
# These variants loop until the runner's timeout (their command has no natural
# end before the planned window), so exit 124 is expected for them only.
# iodine -f and the interactive dnscat2 client also stay connected until the
# runner's timeout kills them.
TIMEOUT_VARIANTS = frozenset(
    {
        "hydra_slow",
        "nmap_slow",
        "smb_slow",
        "dns_slow",
        "iodine",
        "dnscat2",
    }
)


def _attack_run_id(run: object) -> str:
    return (
        f"lab-{run.detector.lower()}-{run.variant_id}-{int(run.start_ts)}"  # type: ignore[attr-defined]
    )


def _label_exit_code(label: GroundTruthRun) -> int | None:
    import re

    match = re.search(r"exit_code=(-?\d+)", label.notes)
    return int(match.group(1)) if match else None


def _write_labels(path: Path, labels: dict[str, GroundTruthRun]) -> None:
    """Write labels atomically, sorted by run window then run id."""

    path.parent.mkdir(parents=True, exist_ok=True)
    ordered = sorted(labels.values(), key=lambda run: (run.start_ts, run.run_id))
    payload = [run.model_dump(mode="json") for run in ordered]
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def _cmd_labgen_attack(args: argparse.Namespace) -> int:
    from ndr.labgen import attacks

    day_start = day_start_for(args.day)
    day = date.fromtimestamp(day_start).isoformat()
    out_dir = Path(args.out)
    labels_path = out_dir / f"labels-{day}.json"
    existing = (
        load_lab_manifest(labels_path) if labels_path.is_file() else []
    )
    merged: dict[str, GroundTruthRun] = {run.run_id: run for run in existing}
    planned = attacks.plan_attacks(
        split=args.split, day_start=day_start, seed=args.seed
    )
    print(
        "exit policy: 0 for every variant; 1 only for "
        + ", ".join(sorted(EXIT_ONE_VARIANTS))
        + "; 124 only for "
        + ", ".join(sorted(TIMEOUT_VARIANTS)),
        flush=True,
    )
    aborted = 0
    failed = 0
    skipped_labelled = 0
    skipped_missing = 0
    for run in planned:
        if not args.dry_run:
            delay = run.start_ts - time.time()
            if delay > 0:
                print(
                    f"waiting {delay:.0f}s for "
                    f"{run.detector}/{run.variant_id} at "
                    f"{datetime.fromtimestamp(run.start_ts, UTC).isoformat()}",
                    flush=True,
                )
                time.sleep(delay)
            elif -delay > 15 * 60:
                run_id = _attack_run_id(run)
                if run_id in merged:
                    skipped_labelled += 1
                    print(
                        json.dumps(
                            {
                                "skipped_past": run_id,
                                "already_labelled": True,
                            },
                            sort_keys=True,
                        ),
                        flush=True,
                    )
                else:
                    skipped_missing += 1
                    print(
                        json.dumps(
                            {
                                "skipped_past": run_id,
                                "already_labelled": False,
                            },
                            sort_keys=True,
                        ),
                        file=sys.stderr,
                        flush=True,
                    )
                continue
        try:
            label = attacks.run_attack(run, dry_run=args.dry_run)
        except attacks.LabRunAborted as exc:
            aborted += 1
            print(f"aborted {run.detector}/{run.variant_id}: {exc}", file=sys.stderr)
            continue
        exit_code = _label_exit_code(label)
        # 0 always; 1 means "completed without a password" only for the
        # hydra-based variants; 124 means the planned timeout only for the
        # looping variants. Every other non-zero exit is a failure: keep the
        # run log (with a failed_exit note) but do not label its window.
        allowed = (
            exit_code is None
            or exit_code == 0
            or (exit_code == 1 and run.variant_id in EXIT_ONE_VARIANTS)
            or (exit_code == 124 and run.variant_id in TIMEOUT_VARIANTS)
        )
        if not allowed:
            failed += 1
            marked = label.model_copy(
                update={"notes": f"{label.notes}; failed_exit={exit_code}"}
            )
            if not args.dry_run:
                run_json = attacks._run_dir(label.run_id) / "run.json"
                if run_json.parent.is_dir():
                    run_json.write_text(
                        marked.model_dump_json(indent=2) + "\n",
                        encoding="utf-8",
                    )
            print(
                f"failed {run.detector}/{run.variant_id}: unexpected exit "
                f"{exit_code}; run kept under the attack output root",
                file=sys.stderr,
            )
            continue
        merged[label.run_id] = label
        # Write after each run so a crash or a killed collection still leaves
        # the completed labels on disk. A dry run plans without executing, so
        # it must not touch the labels file.
        if not args.dry_run:
            _write_labels(labels_path, merged)
        print(
            f"{'planned' if args.dry_run else 'ran'} "
            f"{label.run_id} ({label.variant})",
            flush=True,
        )
    summary = (
        f"{len(planned)} runs, {aborted} aborted, {failed} failed, "
        f"{skipped_labelled} skipped-past (labelled), "
        f"{skipped_missing} skipped-past (missing), "
        f"{len(merged)} labels"
    )
    if args.dry_run:
        print(f"{summary} (dry run, nothing written)", flush=True)
    else:
        _write_labels(labels_path, merged)
        print(f"{summary} in {labels_path}", flush=True)
    return 1 if (aborted or failed or skipped_missing) else 0


def _cmd_labgen_day_manifest(args: argparse.Namespace) -> int:
    from ndr.labgen import attacks

    labels = labels_from_file(Path(args.labels)) if args.labels else []
    hours = list(args.hour) if args.hour else None
    attack_root = Path(attacks.ATTACK_ROOT)
    if not attack_root.is_absolute() and not attack_root.is_dir():
        # Timer services run with cwd=/, not the repo root; the default
        # attack root is relative to the repo (data/lab-v3/attacks).
        candidate = Path(__file__).resolve().parents[1] / attack_root
        if candidate.is_dir():
            attack_root = candidate
    failed = failed_runs_from_attack_root(
        attack_root,
        day_start=day_start_for(args.day),
        labelled_ids={run.run_id for run in labels},
    )
    runs = build_day_manifest(
        args.day, labels, LAN_HOSTS, hours=hours, failed=failed
    )
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(
            [run.model_dump(mode="json") for run in runs], indent=2
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"{len(runs)} runs written to {out}")
    return 0


def _cmd_labgen_benign(args: argparse.Namespace) -> int:
    return run_day(args.profile, day=args.day, dry_run=args.dry_run)


def _cmd_labgen_inventory(args: argparse.Namespace) -> int:
    report = inventory()
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"ok: {report['ok']}")
        for problem in report["problems"]:
            print(f"problem: {problem}")
        for name in report["missing"]:
            print(f"missing: {name}")
    return 0 if report["ok"] else 1


def _cmd_labgen_replay(args: argparse.Namespace) -> int:
    out = Path(args.out)
    raw_out = out / "raw"
    site = Path(args.site)
    rules = Path(args.rules)
    replay_capture(
        Path(args.pcap),
        raw_out,
        site_dir=site,
        rules_dir=rules,
        docker=args.docker,
    )
    write_replay_manifest(
        raw_out,
        zeek_version=ZEEK_VERSION,
        zeek_image=resolve_image_digest(ZEEK_IMAGE, docker=args.docker),
        site_commit=_site_commit(site),
        suricata_image=resolve_image_digest(SURICATA_IMAGE, docker=args.docker),
        rules_sha256=sha256_file(rules / "suricata.rules"),
    )

    # prepare_lab_runs needs an empty output root, but raw logs stay under
    # ``out/raw`` for relabelling; stage the runs and move them into place.
    staging = out / ".runs"
    paths: list[Path] = []
    try:
        paths = prepare_lab_v3([raw_out], Path(args.labels), staging)
        collisions = [out / path.name for path in paths if (out / path.name).exists()]
        if collisions:
            raise ValueError(f"{collisions[0]}: run directory already exists")
        for path in paths:
            path.rename(out / path.name)
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    print(f"prepared {len(paths)} lab-v3 runs in {out}")
    return 0


def _cmd_lab_eval(args: argparse.Namespace) -> int:
    if args.ml_only:
        from ndr.eval_ml_only import evaluate_ml_only

        if args.compare or args.match_budget or args.enrichment is not None:
            raise ValueError("--ml-only uses its own diagnostic comparison")
        if args.splits is None:
            raise ValueError("--ml-only requires an explicit --splits manifest")
        out = Path(args.out) if args.out else Path(args.workdir) / "ml-only-eval.json"
        result = evaluate_ml_only(
            Path(args.runs), Path(args.splits), Path(args.models), out
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    if args.compare:
        out = Path(args.out) if args.out else Path(args.workdir) / "eval.json"
        result = evaluate_lab(
            corpus=Path(args.runs),
            models=Path(args.models),
            splits=Path(args.splits or "configs/lab-v3-splits.json"),
            out=out,
            budget=args.budget,
            match_budget=args.match_budget,
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    summary = run_lab_eval(
        runs_root=Path(args.runs),
        splits_path=Path(args.splits or "configs/lab-splits.json"),
        models_dir=Path(args.models),
        workdir=Path(args.workdir),
        enrichment_path=Path(args.enrichment) if args.enrichment else None,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _cmd_split_v3(args: argparse.Namespace) -> int:
    split = build_lab_v3_split(
        Path(args.runs),
        Path(args.variants),
        train_days=parse_day_ranges(args.train_days),
        calibration_days=parse_day_ranges(args.calibration_days),
        report_days=parse_day_ranges(args.report_days),
    )
    write_lab_v3_split(split, Path(args.out))
    print(f"wrote {len(split)} detector splits to {args.out}")
    return 0


def _cmd_lab_train(args: argparse.Namespace) -> int:
    manifest = train_lab_models(
        runs_root=Path(args.runs),
        splits_path=Path(args.splits),
        out_dir=Path(args.out),
        seed=args.seed,
        resolvers=tuple(args.resolvers),
        ml_only=args.ml_only,
    )
    print(json.dumps(manifest, indent=2, sort_keys=True))
    return 0


def _cmd_elk_export(args: argparse.Namespace) -> int:
    alerts = load_alerts(Path(args.alerts))
    exported = export_alerts(alerts, ElkConfig.from_env(args.index))
    print(f"exported {exported} alerts to {args.index}")
    return 0


def _cmd_dataset_prep(args: argparse.Namespace) -> int:
    summary = prepare_datasets(
        root=Path(args.root),
        out_dir=Path(args.out),
        seed=args.seed,
        zeek=args.zeek,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _cmd_dataset_qc(args: argparse.Namespace) -> int:
    thresholds: dict[str, float] = {}
    for item in args.threshold or []:
        key, separator, value = item.partition("=")
        if not separator:
            raise ValueError(f"--threshold expects KEY=VALUE, got {item!r}")
        thresholds[key.strip()] = float(value)
    report = qc_runs(Path(args.runs), thresholds=thresholds)
    if args.json:
        write_qc(report, Path(args.json))
        print(
            json.dumps(
                {
                    "runs": len(report["runs"]),
                    "sources": len(report["sources"]),
                    "flagged_runs": len(report["flagged_runs"]),
                    "flagged_sources": report["flagged_sources"],
                    "duplicate_captures": len(
                        report["duplicate_captures"]
                    ),
                },
                sort_keys=True,
            )
        )
    else:
        print(json.dumps(report, indent=2, sort_keys=True))
    return 0


def _cmd_dataset_train(args: argparse.Namespace) -> int:
    summary = train_datasets(
        runs_dir=Path(args.runs),
        models_dir=Path(args.models),
        seed=args.seed,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _parse_window(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("window timestamps must include a timezone")
    return parsed


def _cmd_stream(args: argparse.Namespace) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    config = StreamConfig.load(Path(args.config))
    run_worker(config)
    return 0


def _cmd_infer(args: argparse.Namespace) -> int:
    workdir = Path(args.workdir)
    emit_start = None
    emit_end = None
    if args.raw:
        if args.window_minutes != 10:
            raise ValueError("--window-minutes must be 10")
        if bool(args.window_start) != bool(args.window_end):
            raise ValueError("--window-start and --window-end must be used together")
        if args.window_start:
            emit_start = _parse_window(args.window_start)
            emit_end = _parse_window(args.window_end)
            if emit_end - emit_start != timedelta(minutes=args.window_minutes):
                raise ValueError(
                    "window span must equal --window-minutes "
                    f"({args.window_minutes} minutes)"
                )
            for label, value in (("start", emit_start), ("end", emit_end)):
                if int(value.timestamp()) % ALIGNMENT_SECONDS != 0:
                    raise ValueError(
                        f"window {label} must be aligned to "
                        f"{ALIGNMENT_SECONDS} seconds"
                    )
        else:
            now = datetime.now(UTC)
            emit_end = datetime.fromtimestamp(
                (int(now.timestamp()) // 600) * 600, tz=UTC
            )
            emit_start = emit_end - timedelta(minutes=args.window_minutes)
        lookback_start = emit_end - timedelta(seconds=LOOKBACK_SECONDS)
        workdir.mkdir(parents=True, exist_ok=True)
        runs_root = workdir / "runs"
        runs_root.mkdir(parents=True, exist_ok=True)
        prepare_live_run(
            [Path(path) for path in args.raw],
            runs_root,
            lookback_start,
            emit_end,
        )
        runs_dir = runs_root
    else:
        if args.window_start or args.window_end:
            raise ValueError("window args require --raw")
        runs_dir = Path(args.runs)

    summary = run_infer(
        runs_dir=runs_dir,
        workdir=workdir,
        model_dirs=model_dirs_from_root(Path(args.models)),
        enrichment_path=Path(args.enrichment) if args.enrichment else None,
        export_elk=args.export_elk,
        emit_start=emit_start,
        emit_end=emit_end,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _add_detector_commands(
    subparsers,
    *,
    prefix: str,
    synth_default: str,
    model_default: str,
    detection_default: str,
    report_default: str,
    title: str,
    run_filename: str,
    generate_fn,
    train_fn,
    score_fn,
    train_accepts_seed: bool = True,
    target_fp_default: float = 10.0,
    benign_runs_default: int = 6,
    attack_runs_default: int = 6,
    demo_fp_budget_per_day: float | None = None,
) -> None:
    synth = subparsers.add_parser(
        f"{prefix}-synth", help=f"generate the synthetic {prefix} corpus"
    )
    synth.add_argument("--out", default=synth_default)
    synth.add_argument("--seed", type=int, default=42)
    synth.add_argument("--benign-runs", type=int, default=benign_runs_default)
    synth.add_argument("--attack-runs", type=int, default=attack_runs_default)

    def run_synth(args: argparse.Namespace) -> int:
        runs = generate_fn(
            out_dir=Path(args.out),
            seed=args.seed,
            benign_runs=args.benign_runs,
            attack_runs=args.attack_runs,
        )
        print(f"generated {len(runs)} {prefix} runs in {args.out}")
        return 0

    synth.set_defaults(func=run_synth)

    train_parser = subparsers.add_parser(
        f"{prefix}-train", help=f"train the {prefix} model"
    )
    train_parser.add_argument("--input", default=synth_default)
    train_parser.add_argument("--out", default=model_default)
    if train_accepts_seed:
        train_parser.add_argument("--seed", type=int, default=42)
    train_parser.add_argument(
        "--target-fp-per-day", type=float, default=target_fp_default
    )

    def run_train(args: argparse.Namespace) -> int:
        kwargs: dict = {
            "out_dir": Path(args.out),
            "fp_budget_per_day": args.target_fp_per_day,
        }
        if train_accepts_seed:
            kwargs["seed"] = args.seed
        metadata = train_fn(ordered_split(Path(args.input)), **kwargs)
        print(f"trained {metadata.model_name} {metadata.version} in {args.out}")
        print(
            f"threshold={metadata.threshold:.6f} "
            f"windows={metadata.training['windows']}"
        )
        print(json.dumps(metadata.metrics, indent=2))
        return 0

    train_parser.set_defaults(func=run_train)

    score_parser = subparsers.add_parser(
        f"{prefix}-score", help=f"score snapshots with the {prefix} model"
    )
    score_parser.add_argument("--input", default=synth_default)
    score_parser.add_argument("--model", default=model_default)
    score_parser.add_argument("--out", default=detection_default)

    def run_score(args: argparse.Namespace) -> int:
        events = score_fn(
            input_dir=Path(args.input),
            model_dir=Path(args.model),
            out_path=Path(args.out),
        )
        alerts = sum(1 for event in events if event.is_alert)
        print(f"wrote {len(events)} detections ({alerts} alerts) to {args.out}")
        return 0

    score_parser.set_defaults(func=run_score)

    report_parser = subparsers.add_parser(
        f"{prefix}-report", help=f"build the {prefix} metric report"
    )
    report_parser.add_argument("--detections", default=detection_default)
    report_parser.add_argument("--input", default=synth_default)
    report_parser.add_argument("--out", default=report_default)
    report_parser.add_argument("--target-fp-per-day", type=float, default=10.0)

    def run_report(args: argparse.Namespace) -> int:
        summary = build_report(
            detections_path=Path(args.detections),
            input_dir=Path(args.input),
            out_path=Path(args.out),
            title=title,
            target_fp_per_day=args.target_fp_per_day,
            run_filename=run_filename,
        )
        print(json.dumps(summary, indent=2))
        return 0

    report_parser.set_defaults(func=run_report)

    demo = subparsers.add_parser(
        f"{prefix}-demo", help=f"run the full synthetic {prefix} pipeline"
    )
    demo.add_argument("--workdir", default=f"data/{prefix}-demo")
    demo.add_argument("--seed", type=int, default=42)

    def run_demo(args: argparse.Namespace) -> int:
        workdir = Path(args.workdir)
        synthetic = workdir / "synthetic"
        model = workdir / "model"
        detections = workdir / f"{prefix}.jsonl"
        report = workdir / "report.md"
        generate_fn(
            out_dir=synthetic,
            seed=args.seed,
            benign_runs=benign_runs_default,
            attack_runs=attack_runs_default,
        )
        kwargs: dict = {
            "out_dir": model,
            "fp_budget_per_day": (
                demo_fp_budget_per_day
                if demo_fp_budget_per_day is not None
                else target_fp_default
            ),
        }
        if train_accepts_seed:
            kwargs["seed"] = args.seed
        train_fn(ordered_split(synthetic), **kwargs)
        score_fn(input_dir=synthetic, model_dir=model, out_path=detections)
        summary = build_report(
            detections_path=detections,
            input_dir=synthetic,
            out_path=report,
            title=title,
            target_fp_per_day=10.0,
            run_filename=run_filename,
        )
        print(json.dumps(summary, indent=2))
        return 0

    demo.set_defaults(func=run_demo)


def _add_llm_provider_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--provider",
        choices=("mock", "openai"),
        default="mock",
        help="mock for offline tests, openai for an OpenAI-compatible server",
    )
    parser.add_argument(
        "--base-url",
        default=None,
        help="OpenAI-compatible base URL; defaults to NDR_LLM_BASE_URL",
    )
    parser.add_argument(
        "--model",
        default=None,
        help="served model name; defaults to NDR_LLM_MODEL",
    )
    parser.add_argument(
        "--api-key",
        default=None,
        help="bearer token; defaults to NDR_LLM_API_KEY",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="request timeout in seconds; defaults to NDR_LLM_TIMEOUT or 120",
    )
    parser.add_argument(
        "--max-tokens",
        type=int,
        default=None,
        help="max output tokens; defaults to NDR_LLM_MAX_TOKENS or 700",
    )
    parser.add_argument(
        "--json-mode",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="constrain output with response_format=json_schema (disable if the server rejects it)",
    )


# --- public-source commands (Task 3) -------------------------------------
def _cmd_public_prep(args: argparse.Namespace) -> int:
    from ndr.public import prepare_public_source

    summary = prepare_public_source(
        Path(args.source),
        Path(args.out),
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _cmd_public_train(args: argparse.Namespace) -> int:
    from ndr.public_models import train_public_models

    manifest = train_public_models(
        runs_root=Path(args.runs),
        configs_dir=Path(args.configs),
        audits_dir=Path(args.audits),
        out_dir=Path(args.out),
        seed=args.seed,
        detectors=set(args.detectors) if args.detectors else None,
    )
    print(json.dumps(manifest, indent=2, sort_keys=True))
    return 0


def _cmd_recalibrate(args: argparse.Namespace) -> int:
    from ndr.recalibrate import recalibrate_model

    metadata = recalibrate_model(
        Path(args.model),
        [Path(path) for path in args.runs],
        Path(args.out),
        fp_budget_per_day=args.fp_budget,
    )
    print(
        json.dumps(
            {
                "model": metadata.model_name,
                "threshold": metadata.threshold,
                "calibration": metadata.calibration,
                "calibration_source": (
                    metadata.calibration_source
                    or metadata.training.get("calibration_source")
                ),
                "calibration_runs": metadata.training.get(
                    "calibration_runs", []
                ),
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    from ndr.audit import run_audit

    report = run_audit(
        args.detector,
        [Path(path) for path in args.runs],
        Path(args.out),
        folds=args.folds,
        seed=args.seed,
        fp_budget_per_day=args.fp_budget,
        max_windows_per_run=(
            None if args.max_windows_per_run == 0 else args.max_windows_per_run
        ),
        level=args.level,
    )
    print(
        json.dumps(
            {
                "detector": report["detector"],
                "out": str(Path(args.out)),
                "sources": len(report["sources"]),
                "qc_excluded_sources": report["qc_excluded_sources"],
                "environment_probe": report["environment_probe"].get(
                    "verdict", "unavailable"
                ),
                "recommendation": report["recommendation"],
                "warnings": len(report["warnings"]),
                "runtime_seconds": report["runtime_seconds"],
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ndr")
    subparsers = parser.add_subparsers(dest="command", required=True)

    synth = subparsers.add_parser("synth", help="generate synthetic Zeek conn logs")
    synth.add_argument("--out", default="data/synthetic")
    synth.add_argument("--seed", type=int, default=42)
    synth.add_argument("--benign-runs", type=int, default=D1_BENIGN_RUNS)
    synth.add_argument("--attack-runs", type=int, default=4)
    synth.add_argument("--benign-minutes", type=int, default=60)
    synth.set_defaults(func=_cmd_synth)

    train_parser = subparsers.add_parser("train", help="train the D1 Isolation Forest")
    train_parser.add_argument("--input", default="data/synthetic")
    train_parser.add_argument("--out", default="data/model/anomaly")
    train_parser.add_argument("--seed", type=int, default=42)
    train_parser.add_argument("--target-fp-per-day", type=float, default=5.0)
    train_parser.set_defaults(func=_cmd_train)

    score_parser = subparsers.add_parser("score", help="score snapshots")
    score_parser.add_argument("--input", default="data/synthetic")
    score_parser.add_argument("--model", default="data/model/anomaly")
    score_parser.add_argument("--out", default="data/detections/detections.jsonl")
    score_parser.set_defaults(func=_cmd_score)

    report_parser = subparsers.add_parser("report", help="build the metric report")
    report_parser.add_argument("--detections", default="data/detections/detections.jsonl")
    report_parser.add_argument("--input", default="data/synthetic")
    report_parser.add_argument("--out", default="data/reports/anomaly.md")
    report_parser.set_defaults(func=_cmd_report)

    beacon_synth = subparsers.add_parser(
        "beacon-synth", help="generate the synthetic D5 beacon corpus"
    )
    beacon_synth.add_argument("--out", default="data/beacon-synth")
    beacon_synth.add_argument("--seed", type=int, default=42)
    beacon_synth.add_argument(
        "--benign-runs", type=int, default=BEACON_SYNTH_BENIGN_RUNS
    )
    beacon_synth.add_argument("--attack-runs", type=int, default=6)
    beacon_synth.set_defaults(func=_cmd_beacon_synth)

    beacon_train = subparsers.add_parser(
        "beacon-train", help="train the D5 beaconing ensemble"
    )
    beacon_train.add_argument("--input", default="data/beacon-synth")
    beacon_train.add_argument("--out", default="data/model/beacon")
    beacon_train.add_argument("--seed", type=int, default=42)
    beacon_train.add_argument("--target-fp-per-day", type=float, default=1.0)
    beacon_train.set_defaults(func=_cmd_beacon_train)

    beacon_score = subparsers.add_parser(
        "beacon-score", help="score snapshots with the D5 model"
    )
    beacon_score.add_argument("--input", default="data/beacon-synth")
    beacon_score.add_argument("--model", default="data/model/beacon")
    beacon_score.add_argument("--out", default="data/detections/beacon.jsonl")
    beacon_score.set_defaults(func=_cmd_beacon_score)

    beacon_report = subparsers.add_parser(
        "beacon-report", help="build the D5 metric report"
    )
    beacon_report.add_argument(
        "--detections", default="data/detections/beacon.jsonl"
    )
    beacon_report.add_argument("--input", default="data/beacon-synth")
    beacon_report.add_argument("--out", default="data/reports/beacon.md")
    beacon_report.add_argument("--target-fp-per-day", type=float, default=10.0)
    beacon_report.set_defaults(func=_cmd_beacon_report)

    beacon_demo = subparsers.add_parser(
        "beacon-demo", help="run the full synthetic D5 pipeline"
    )
    beacon_demo.add_argument("--workdir", default="data/beacon-demo")
    beacon_demo.add_argument("--seed", type=int, default=42)
    beacon_demo.set_defaults(func=_cmd_beacon_demo)

    dns_synth = subparsers.add_parser(
        "dns-synth", help="generate the synthetic D7 DNS corpus"
    )
    dns_synth.add_argument("--out", default="data/dns-synth")
    dns_synth.add_argument("--seed", type=int, default=42)
    dns_synth.add_argument(
        "--benign-runs", type=int, default=DNS_SYNTH_BENIGN_RUNS
    )
    dns_synth.add_argument("--attack-runs", type=int, default=6)
    dns_synth.set_defaults(func=_cmd_dns_synth)

    dns_train = subparsers.add_parser(
        "dns-train", help="train the D7 DNS tunneling model"
    )
    dns_train.add_argument("--input", default="data/dns-synth")
    dns_train.add_argument("--out", default="data/model/dns")
    dns_train.add_argument("--seed", type=int, default=42)
    dns_train.add_argument(
        "--target-fp-per-day", type=float, default=1.0
    )
    dns_train.set_defaults(func=_cmd_dns_train)

    dns_score = subparsers.add_parser(
        "dns-score", help="score DNS windows with the D7 model"
    )
    dns_score.add_argument("--input", default="data/dns-synth")
    dns_score.add_argument("--model", default="data/model/dns")
    dns_score.add_argument("--out", default="data/detections/dns.jsonl")
    dns_score.set_defaults(func=_cmd_dns_score)

    dns_report = subparsers.add_parser(
        "dns-report", help="build the D7 metric report"
    )
    dns_report.add_argument("--detections", default="data/detections/dns.jsonl")
    dns_report.add_argument("--input", default="data/dns-synth")
    dns_report.add_argument("--out", default="data/reports/dns.md")
    dns_report.add_argument("--target-fp-per-day", type=float, default=10.0)
    dns_report.set_defaults(func=_cmd_dns_report)

    dns_demo = subparsers.add_parser(
        "dns-demo", help="run the full synthetic D7 pipeline"
    )
    dns_demo.add_argument("--workdir", default="data/dns-demo")
    dns_demo.add_argument("--seed", type=int, default=42)
    dns_demo.set_defaults(func=_cmd_dns_demo)

    risk_build = subparsers.add_parser(
        "risk-build", help="deduplicate detections and build risk alerts"
    )
    risk_build.add_argument("--input", default="data/detections")
    risk_build.add_argument("--out", default="data/alerts/alerts.jsonl")
    risk_build.add_argument("--enrichment", default=None)
    risk_build.set_defaults(func=_cmd_risk_build)

    risk_report = subparsers.add_parser(
        "risk-report", help="build the D8 risk fusion report"
    )
    risk_report.add_argument("--alerts", default="data/alerts/alerts.jsonl")
    risk_report.add_argument("--input", default="data/detections")
    risk_report.add_argument("--out", default="data/reports/risk.md")
    risk_report.set_defaults(func=_cmd_risk_report)

    risk_demo = subparsers.add_parser(
        "risk-demo", help="run the full synthetic D8 pipeline"
    )
    risk_demo.add_argument("--workdir", default="data/risk-demo")
    risk_demo.add_argument("--seed", type=int, default=42)
    risk_demo.set_defaults(func=_cmd_risk_demo)

    _add_detector_commands(
        subparsers,
        prefix="scan",
        synth_default="data/scan-synth",
        model_default="data/model/scan",
        detection_default="data/detections/scan.jsonl",
        report_default="data/reports/scan.md",
        title="D2 scan report (synthetic)",
        run_filename="conn.jsonl",
        generate_fn=generate_scan_corpus,
        train_fn=train_scan,
        score_fn=score_scan,
        train_accepts_seed=False,
        # Production budget; the demo uses 8 benign runs (>= 200 benign
        # scan windows in its stratified calibration quarter) and F = 50.
        target_fp_default=1.0,
        demo_fp_budget_per_day=SYNTH_FP_BUDGET_PER_DAY,
        benign_runs_default=8,
    )
    _add_detector_commands(
        subparsers,
        prefix="brute",
        synth_default="data/brute-synth",
        model_default="data/model/brute",
        detection_default="data/detections/brute.jsonl",
        report_default="data/reports/brute.md",
        title="D3 brute force report (synthetic)",
        run_filename="ssh.jsonl",
        generate_fn=generate_brute_corpus,
        train_fn=train_brute,
        score_fn=score_brute,
        train_accepts_seed=False,
        # Production budget; only brute-demo uses the synthetic 50 (its
        # calibration quarter spans 2.5 h and needs F >= 19.2). 18 benign
        # runs keep >= 200 auth windows in that quarter.
        target_fp_default=1.0,
        demo_fp_budget_per_day=SYNTH_FP_BUDGET_PER_DAY,
        benign_runs_default=18,
    )
    _add_detector_commands(
        subparsers,
        prefix="malware",
        synth_default="data/malware-synth",
        model_default="data/model/malware",
        detection_default="data/detections/malware.jsonl",
        report_default="data/reports/malware.md",
        title="D4 malware download report (synthetic)",
        run_filename="http.jsonl",
        generate_fn=generate_malware_corpus,
        train_fn=train_malware,
        score_fn=score_malware,
        # Production budget; the demo corpus keeps >= 200 benign downloads
        # in its 2.5 h calibration quarter and uses F = 50.
        target_fp_default=0.5,
        demo_fp_budget_per_day=SYNTH_FP_BUDGET_PER_DAY,
        benign_runs_default=20,
    )
    _add_detector_commands(
        subparsers,
        prefix="lateral",
        synth_default="data/lateral-synth",
        model_default="data/model/lateral",
        detection_default="data/detections/lateral.jsonl",
        report_default="data/reports/lateral.md",
        title="D6 lateral movement report (synthetic)",
        run_filename="smb_mapping.jsonl",
        generate_fn=generate_lateral_corpus,
        train_fn=train_lateral,
        score_fn=score_lateral,
        # Production budget; each run yields ~6 windows, so the demo keeps
        # 140 benign runs (>= 200 calibration windows) and F = 50.
        target_fp_default=0.5,
        demo_fp_budget_per_day=SYNTH_FP_BUDGET_PER_DAY,
        benign_runs_default=140,
        attack_runs_default=18,
    )

    llm_triage = subparsers.add_parser(
        "llm-triage", help="triage high/critical alerts with a mock or remote LLM"
    )
    llm_triage.add_argument("--alerts", default="data/alerts/alerts.jsonl")
    llm_triage.add_argument("--out", default="data/triage/triage.jsonl")
    llm_triage.add_argument("--audit", default="data/audit/llm.jsonl")
    _add_llm_provider_args(llm_triage)
    llm_triage.set_defaults(func=_cmd_llm_triage)

    llm_eval = subparsers.add_parser(
        "llm-eval", help="evaluate the LLM triage harness"
    )
    llm_eval.add_argument("--out", default="data/reports/llm-eval.json")
    _add_llm_provider_args(llm_eval)
    llm_eval.set_defaults(func=_cmd_llm_eval)

    response_sim = subparsers.add_parser(
        "response-sim", help="simulate response policy decisions"
    )
    response_sim.add_argument("--alerts", default="data/alerts/alerts.jsonl")
    response_sim.add_argument("--out", default="data/response/decisions.jsonl")
    response_sim.add_argument("--audit", default="data/audit/response.jsonl")
    response_sim.add_argument("--allowlist", default="data/response-allowlist.json")
    response_sim.set_defaults(func=_cmd_response_sim)

    model_card = subparsers.add_parser(
        "model-card", help="render a Markdown model card"
    )
    model_card.add_argument("--model", default="data/model/scan")
    model_card.add_argument("--out", default="data/reports/scan-card.md")
    model_card.set_defaults(func=_cmd_model_card)

    prelab = subparsers.add_parser(
        "prelab-demo", help="run the full synthetic pre-lab pipeline"
    )
    prelab.add_argument("--workdir", default="data/prelab")
    prelab.add_argument("--seed", type=int, default=42)
    _add_llm_provider_args(prelab)
    prelab.set_defaults(func=_cmd_prelab_demo)

    lab_prep = subparsers.add_parser(
        "lab-prep", help="split raw Zeek logs into run directories"
    )
    lab_prep.add_argument(
        "--raw", action="append", required=True, help="raw Zeek log directory"
    )
    lab_prep.add_argument("--manifest", required=True)
    lab_prep.add_argument("--out", default="data/lab/runs")
    lab_prep.set_defaults(func=_cmd_lab_prep)

    split_v3 = subparsers.add_parser(
        "split-v3",
        help="build the per-detector lab-v3 run split from a corpus",
    )
    split_v3.add_argument("--runs", required=True, help="prepared run corpus")
    split_v3.add_argument(
        "--variants",
        required=True,
        help="variant train/report map (configs/lab-v3-splits.json)",
    )
    split_v3.add_argument("--out", required=True, help="output JSON path")
    split_v3.add_argument("--train-days", default="1-2")
    split_v3.add_argument("--calibration-days", default="3-5")
    split_v3.add_argument("--report-days", default="6-7")
    split_v3.set_defaults(func=_cmd_split_v3)

    lab_train = subparsers.add_parser(
        "lab-train", help="train lab detectors from a split manifest"
    )
    lab_train.add_argument("--runs", default="data/lab")
    lab_train.add_argument("--splits", default="configs/lab-splits.json")
    lab_train.add_argument("--out", default="models-lab")
    lab_train.add_argument("--seed", type=int, default=42)
    lab_train.add_argument(
        "--ml-only", action="store_true",
        help="train rule-independent, versioned Zeek-only ML candidates",
    )
    lab_train.add_argument(
        "--resolvers",
        nargs="*",
        default=sorted(LAB_RESOLVERS),
        help=(
            "DNS resolver/forwarder sources excluded from D7 entities "
            f"(default: {' '.join(sorted(LAB_RESOLVERS))})"
        ),
    )
    lab_train.set_defaults(func=_cmd_lab_train)

    lab_eval = subparsers.add_parser(
        "lab-eval", help="score the report split of trained lab models"
    )
    lab_eval.add_argument("--runs", default="data/lab")
    lab_eval.add_argument(
        "--splits",
        default=None,
        help=(
            "split manifest; defaults to configs/lab-v3-splits.json with "
            "--compare and configs/lab-splits.json otherwise"
        ),
    )
    lab_eval.add_argument("--models", default="models-lab")
    lab_eval.add_argument("--workdir", default="data/lab/eval")
    lab_eval.add_argument("--enrichment", default=None)
    lab_eval.add_argument(
        "--ml-only", action="store_true",
        help="diagnostic replay of Zeek-only ML against archived rules",
    )
    lab_eval.add_argument(
        "--compare",
        action="store_true",
        help=(
            "run the five-arm report evaluation (Zeek, Suricata, heuristic, "
            "Isolation Forest, full model) instead of the single-model report"
        ),
    )
    lab_eval.add_argument(
        "--out",
        default=None,
        help="eval.json path for --compare (default: <workdir>/eval.json)",
    )
    lab_eval.add_argument(
        "--budget",
        type=float,
        default=1.0,
        help="FP/day budget for the model arms (default: 1.0)",
    )
    lab_eval.add_argument(
        "--match-budget",
        action="store_true",
        help=(
            "re-score the model arms at the Zeek arm's observed FP/day "
            "(F = 1 when that arm has no false positive)"
        ),
    )
    lab_eval.set_defaults(func=_cmd_lab_eval)

    labgen = subparsers.add_parser(
        "labgen", help="build the lab-v3 corpus from pcap captures"
    )
    labgen_sub = labgen.add_subparsers(dest="labgen_command", required=True)
    labgen_replay = labgen_sub.add_parser(
        "replay", help="replay a pcap with pinned Zeek and Suricata"
    )
    labgen_replay.add_argument("--pcap", required=True)
    labgen_replay.add_argument("--labels", required=True)
    labgen_replay.add_argument("--out", required=True)
    labgen_replay.add_argument("--site", required=True)
    labgen_replay.add_argument("--rules", required=True)
    labgen_replay.add_argument("--docker", default="docker")
    labgen_replay.set_defaults(func=_cmd_labgen_replay)

    labgen_benign = labgen_sub.add_parser(
        "benign", help="run one seeded benign day (systemd timer entry point)"
    )
    labgen_benign.add_argument(
        "--profile",
        required=True,
        help="profile or instance: client, client-210, victim, service, windows",
    )
    labgen_benign.add_argument("--day", default="today")
    labgen_benign.add_argument(
        "--dry-run", action="store_true", help="print the plan without running it"
    )
    labgen_benign.set_defaults(func=_cmd_labgen_benign)

    labgen_attack = labgen_sub.add_parser(
        "attack", help="run one seeded day of lab attacks and write labels"
    )
    labgen_attack.add_argument(
        "--split", required=True, choices=("train", "report", "calibration")
    )
    labgen_attack.add_argument("--day", required=True)
    labgen_attack.add_argument("--seed", type=int, required=True)
    labgen_attack.add_argument("--dry-run", action="store_true")
    labgen_attack.add_argument("--out", default="/mnt/hdd-other/ndr-lab/labels")
    labgen_attack.set_defaults(func=_cmd_labgen_attack)

    labgen_day_manifest = labgen_sub.add_parser(
        "day-manifest",
        help="build one-hour benign runs plus the day's attack labels",
    )
    labgen_day_manifest.add_argument("--day", required=True)
    labgen_day_manifest.add_argument("--labels", default=None)
    labgen_day_manifest.add_argument("--hour", type=int, action="append")
    labgen_day_manifest.add_argument("--out", required=True)
    labgen_day_manifest.set_defaults(func=_cmd_labgen_day_manifest)

    labgen_inventory = labgen_sub.add_parser(
        "inventory", help="check the PVE lab topology"
    )
    labgen_inventory.add_argument("--json", action="store_true")
    labgen_inventory.set_defaults(func=_cmd_labgen_inventory)

    elk_export = subparsers.add_parser(
        "elk-export", help="write fused alerts to Elasticsearch"
    )
    elk_export.add_argument("--alerts", default="data/lab/eval/alerts.jsonl")
    elk_export.add_argument("--index", default="ndr-alerts")
    elk_export.set_defaults(func=_cmd_elk_export)

    dataset_prep = subparsers.add_parser(
        "dataset-prep", help="build training runs from public datasets"
    )
    dataset_prep.add_argument("--root", required=True)
    dataset_prep.add_argument("--out", required=True)
    dataset_prep.add_argument("--seed", type=int, default=42)
    dataset_prep.add_argument("--zeek", default="zeek")
    dataset_prep.set_defaults(func=_cmd_dataset_prep)

    dataset_qc = subparsers.add_parser(
        "dataset-qc", help="audit prepared run logs and window coverage"
    )
    dataset_qc.add_argument("--runs", required=True)
    dataset_qc.add_argument("--json", default=None)
    dataset_qc.add_argument(
        "--threshold",
        action="append",
        default=None,
        help="override a QC threshold, e.g. window_coverage=0.9",
    )
    dataset_qc.set_defaults(func=_cmd_dataset_qc)

    dataset_train = subparsers.add_parser(
        "dataset-train", help="train all detectors from prepared dataset runs"
    )
    dataset_train.add_argument("--runs", required=True)
    dataset_train.add_argument("--models", required=True)
    dataset_train.add_argument("--seed", type=int, default=42)
    dataset_train.set_defaults(func=_cmd_dataset_train)

    # --- public-source commands (Task 3) ---------------------------------
    public_prep = subparsers.add_parser(
        "public-prep",
        help="materialize a labeled public source into run directories",
    )
    public_prep.add_argument("--source", required=True)
    public_prep.add_argument("--out", required=True)
    public_prep.set_defaults(func=_cmd_public_prep)

    public_train = subparsers.add_parser(
        "public-train",
        help="train, evaluate and hash the public D1-D7 model set",
    )
    public_train.add_argument("--runs", required=True)
    public_train.add_argument("--configs", default="configs/public")
    public_train.add_argument("--audits", default="docs/ai-ml-ndr/audits")
    public_train.add_argument("--out", default="models-public")
    public_train.add_argument("--seed", type=int, default=42)
    public_train.add_argument(
        "--detectors",
        nargs="+",
        choices=["D1", "D2", "D3", "D4", "D5", "D6", "D7"],
        default=None,
        help="partial rebuild subset (default: the complete D1-D7 set)",
    )
    public_train.set_defaults(func=_cmd_public_train)

    recalibrate = subparsers.add_parser(
        "recalibrate",
        help="refit a model's calibrators on target-environment benign runs",
    )
    recalibrate.add_argument("--model", required=True)
    recalibrate.add_argument("--runs", nargs="+", required=True)
    recalibrate.add_argument("--out", required=True)
    recalibrate.add_argument("--fp-budget", type=float, default=None)
    recalibrate.set_defaults(func=_cmd_recalibrate)

    audit = subparsers.add_parser(
        "audit",
        help="run the §6.4 environment, held-out and robustness audit",
    )
    audit.add_argument(
        "--detector",
        required=True,
        choices=["D1", "D2", "D3", "D4", "D5", "D6", "D7"],
    )
    audit.add_argument("--runs", nargs="+", required=True)
    audit.add_argument("--out", required=True)
    audit.add_argument(
        "--level",
        choices=["suspicion", "confirmed"],
        default=None,
        help="D5 window level to audit (default: the detector's own spec)",
    )
    audit.add_argument("--folds", type=int, default=5)
    audit.add_argument("--seed", type=int, default=42)
    audit.add_argument("--fp-budget", type=float, default=None)
    audit.add_argument(
        "--max-windows-per-run",
        type=int,
        default=10_000,
        help="deterministic per-run window cap (0 disables)",
    )
    audit.set_defaults(func=_cmd_audit)

    infer = subparsers.add_parser(
        "infer", help="score live or prepared runs and write alerts"
    )
    source = infer.add_mutually_exclusive_group(required=True)
    source.add_argument("--raw", action="append", help="raw Zeek log directory")
    source.add_argument("--runs", help="prepared run directory")
    infer.add_argument("--models", required=True)
    infer.add_argument("--workdir", required=True)
    infer.add_argument("--window-minutes", type=int, default=10)
    infer.add_argument("--window-start", default=None)
    infer.add_argument("--window-end", default=None)
    infer.add_argument("--enrichment", default=None)
    infer.add_argument("--export-elk", action="store_true")
    infer.set_defaults(func=_cmd_infer)

    stream = subparsers.add_parser(
        "stream", help="run the streaming Redis -> scoring -> Elasticsearch worker"
    )
    stream.add_argument("--config", required=True, help="stream TOML config")
    stream.set_defaults(func=_cmd_stream)

    demo = subparsers.add_parser("demo", help="run the full synthetic pipeline")
    demo.add_argument("--workdir", default="data/demo")
    demo.add_argument("--seed", type=int, default=42)
    demo.add_argument("--benign-runs", type=int, default=D1_BENIGN_RUNS)
    demo.add_argument("--attack-runs", type=int, default=4)
    demo.add_argument("--benign-minutes", type=int, default=60)
    demo.set_defaults(func=_cmd_demo)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (ValueError, FileNotFoundError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

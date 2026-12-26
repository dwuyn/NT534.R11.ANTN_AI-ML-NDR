"""One isolated PVE collection; reads lab services, never promotes bundles."""

from __future__ import annotations

import argparse
import json
import os
import random
import shutil
import signal
import subprocess
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from threading import Event, Lock

from ndr.contracts import GroundTruthRun
from ndr.dataqc import qc_run
from ndr.evaluation import evaluate, poisson_rate_interval
from ndr.features.brute import load_auth_records
from ndr.recalibrate import recalibrate_model
from ndr.splits import observed_days
from ndr.stream.ml_alerts import build_ml_alerts
from ndr.two_component import score_two_component, snapshots_for_run, validate_ml_only

# Network 0 is the original lab. Networks 1-3 are full clones with the same
# addresses on their own host-less bridges, so they never see each other.
NETWORKS = (0, 1, 2, 3)
CLIENTS = (210, 211, 212)
PEERS = ("10.77.0.10", "10.77.0.11", "10.77.0.12", "10.77.0.13", "10.77.0.30")
SCOPE = (
    "("
    + " or ".join("src host " + ip for ip in PEERS)
    + ") and ("
    + " or ".join("dst host " + ip for ip in PEERS)
    + ")"
)
BLOCK_SECONDS = 21600
# Six sequential seed blocks fit the forest; then three rounds of four networks
# calibrate and three later rounds are the holdout.
SEEDS = 6
ROUNDS = 6
ADAPT = SEEDS + 3 * len(NETWORKS)
BLOCKS = SEEDS + ROUNDS * len(NETWORKS)
FAMILIES = ("conn", "ssh", "ftp")
CANDIDATES = {"D2": "public_only", "D3": "public_plus_pve"}
ARMS = ("public_only", "pve_only", "public_plus_pve")


def stamp(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, UTC).strftime("%Y%m%dT%H%M%SZ")


def partitions(runs):
    if len(runs) != BLOCKS:
        raise ValueError(f"need {BLOCKS} complete blocks; got {len(runs)}")
    labels = [
        GroundTruthRun.model_validate_json((path / "run.json").read_text())
        for path in runs
    ]
    last_end = {}
    for path, label in zip(runs, labels, strict=True):
        seconds = (label.end_ts - label.start_ts).total_seconds()
        if (
            label.kind != "benign"
            or label.source != "pve-d2d3-benign"
            or seconds != BLOCK_SECONDS
        ):
            raise ValueError(f"invalid calibration block: {path.name}")
        network = path.name.partition("-n")[2] or "0"
        if network in last_end and label.start_ts < last_end[network]:
            raise ValueError(f"overlapping or out-of-order block: {path.name}")
        last_end[network] = label.end_ts
    # Fit, calibration and holdout must not share wall-clock time on any network.
    for cut in (ADAPT // 3, ADAPT):
        if max(r.end_ts for r in labels[:cut]) > min(r.start_ts for r in labels[cut:]):
            raise ValueError(f"split at block {cut} overlaps in time")
    return runs[:ADAPT], runs[ADAPT:]


def output(path: Path, value) -> None:
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(value, indent=2, default=str) + "\n")
    temp.replace(path)


def guest(vmid, *args, stdin=None, timeout=25, check=True):
    command = ["pct", "exec", str(vmid), "--keep-env", "0", "--", *args]
    try:
        return subprocess.run(
            command,
            input=stdin,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=check,
        )
    except subprocess.TimeoutExpired:
        if check:
            raise
        # One slow workload command is a counted error, not a lost round.
        return subprocess.CompletedProcess(command, 124, "", "timed out")


def login(vmid, public_key, secret):
    return guest(
        vmid,
        "sh",
        "-c",
        """set -eu
IFS= read -r SSHPASS
export SSHPASS
known=$(mktemp)
trap 'rm -f "$known"' EXIT
printf '10.77.0.10 %s\n' "$1" > "$known"
timeout 12s sshpass -e ssh -n -o UserKnownHostsFile="$known" -o GlobalKnownHostsFile=/dev/null \
  -o StrictHostKeyChecking=yes -o PreferredAuthentications=password -o PubkeyAuthentication=no \
  -o NumberOfPasswordPrompts=1 -o ConnectTimeout=5 -o LogLevel=ERROR labadmin@10.77.0.10 true
""",
        "sh",
        public_key,
        stdin=secret + "\n",
        check=False,
    ).returncode


def ftp_login(vmid, secret):
    """List the labadmin FTP home; the credential travels on stdin only."""
    quoted = secret.replace("\\", "\\\\").replace('"', '\\"')
    return guest(
        vmid,
        "curl",
        "-sS",
        "--max-time",
        "10",
        "--list-only",
        "-o",
        "/dev/null",
        "-K",
        "-",
        "ftp://10.77.0.10/",
        stdin=f'user = "labadmin:{quoted}"\n',
        check=False,
    ).returncode


def workload(vmid, public_key, password, stop, counters, lock, smoke):
    rng = random.Random(9710 + vmid + int(time.time()) // 86400)
    iteration = 0
    client = vmid % 1000 - CLIENTS[0]
    if not smoke and stop.wait(client * 25):
        return
    while not stop.is_set():
        offset = (client + iteration) % 4
        if smoke or offset == 0:
            rc = guest(
                vmid,
                "curl",
                "-fsS",
                "--max-time",
                "6",
                "--user",
                "anonymous:ndr-calibration",
                "-o",
                "/dev/null",
                "ftp://10.77.0.10/readme.txt",
                check=False,
            ).returncode
            with lock:
                counters["ftp_ok" if rc == 0 else "ftp_error"] += 1
            # Zeek logs no failed OpenSSH password here, but it does log an FTP
            # 530: the visible benign failure D3 needs in calibration and holdout.
            if smoke or rng.random() < 0.05:
                for _ in range(rng.choice((1, 1, 2))):
                    rc = ftp_login(vmid, "ndr-collection-typo")
                    with lock:
                        counters["ftp_typo" if rc == 67 else "ftp_typo_unexpected"] += 1
                    if stop.wait(rng.uniform(2, 6)):
                        return
                rc = ftp_login(vmid, password)
                with lock:
                    counters["ftp_login_ok" if rc == 0 else "ftp_login_error"] += 1
        if smoke or (iteration + vmid) % 6 == 0:
            # At most one deliberate typo, before a valid login on the same fixture account.
            if smoke or rng.random() < 0.18:
                rc = login(vmid, public_key, "ndr-collection-typo")
                with lock:
                    counters[
                        "ssh_typo" if rc in (5, 255) else "ssh_typo_unexpected"
                    ] += 1
                if stop.wait(2):
                    return
            rc = login(vmid, public_key, password)
            with lock:
                counters["ssh_ok" if rc == 0 else "ssh_error"] += 1
        if smoke or offset != 1:
            rc = guest(
                vmid,
                "dig",
                "@10.77.0.30",
                "+norecurse",
                "+time=2",
                "+tries=1",
                "+noall",
                "example.test",
                "SOA",
                check=False,
            ).returncode
            with lock:
                counters["dns_ok" if rc == 0 else "dns_error"] += 1
        host = "10.77.0.10" if offset < 2 else "10.77.0.30"
        url = f"http://{host}/" if offset % 2 == 0 else f"http://{host}:9100/metrics"
        rc = guest(
            vmid, "curl", "-fsS", "--max-time", "6", "-o", "/dev/null", url, check=False
        ).returncode
        with lock:
            counters["http_ok" if rc == 0 else "http_error"] += 1
        if smoke or rng.random() < 0.01:
            # A client occasionally retries a service that is down.  Closed
            # ports 3306/8080 on lab hosts yield refused connections (REJ):
            # the benign hard negative for the scan model's failure shape.
            target = rng.choice(("10.77.0.10", "10.77.0.30"))
            port = rng.choice((3306, 8080))
            for _ in range(rng.choice((1, 1, 2, 3))):
                rc = guest(
                    vmid,
                    "curl",
                    "-sS",
                    "--max-time",
                    "2",
                    "-o",
                    "/dev/null",
                    f"http://{target}:{port}/",
                    check=False,
                ).returncode
                with lock:
                    counters[
                        "dead_service" if rc != 0 else "dead_service_unexpected"
                    ] += 1
                if stop.wait(rng.uniform(3, 12)):
                    return
        iteration += 1
        if smoke or stop.wait(rng.uniform(65, 160)):
            return


def zeek_logs(pcap, dest):
    temp = guest(220, "mktemp", "-d", "/tmp/ndr-calibration.XXXXXXXX").stdout.strip()
    if not temp.startswith("/tmp/ndr-calibration."):
        raise ValueError("unexpected Zeek scratch path")
    try:
        subprocess.run(
            ["pct", "push", "220", str(pcap), temp + "/input.pcap"],
            check=True,
            timeout=40,
        )
        result = guest(
            220,
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--cpus",
            "1",
            "--memory",
            "1g",
            "-v",
            f"{temp}:/out",
            "-w",
            "/out",
            "zeek/zeek:9.0.1",
            "zeek",
            "-C",
            "-r",
            "/out/input.pcap",
            "LogAscii::use_json=T",
            check=False,
            timeout=120,
        )
        if result.returncode:
            raise RuntimeError(
                f"Zeek replay failed ({result.returncode}): {result.stderr[-500:]}"
            )
        for family in FAMILIES:
            name = f"{temp}/{family}.log"
            target = dest / f"{family}.jsonl"
            if guest(220, "test", "-f", name, check=False).returncode:
                target.touch()
            else:
                subprocess.run(
                    ["pct", "pull", "220", name, str(target)], check=True, timeout=40
                )
                if family == "ftp":
                    # Keep D3 reply codes but no FTP identity or credential.
                    redacted = target.with_suffix(".redacted")
                    with target.open() as src, redacted.open("x") as dst:
                        for line in src:
                            row = json.loads(line)
                            for field in ("user", "password", "arg"):
                                row.pop(field, None)
                            dst.write(json.dumps(row) + "\n")
                    redacted.replace(target)
    finally:
        guest(220, "rm", "-rf", "--", temp)


def start_capture(pcap, bridge):
    return subprocess.Popen(
        [
            "tcpdump",
            "-i",
            bridge,
            "-Q",
            "in",
            "-s",
            "0",
            "-U",
            "-Z",
            "root",
            "-w",
            str(pcap),
            SCOPE,
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )


def finish_capture(proc):
    if proc.poll() is not None:
        raise RuntimeError("tcpdump exited early: " + proc.communicate()[1])
    proc.send_signal(signal.SIGINT)
    _, message = proc.communicate(timeout=10)
    if proc.returncode or "0 packets dropped by kernel" not in message:
        raise RuntimeError("capture incomplete: " + message)
    return message


def write_block(root, pcap, start, end, network):
    dest = root / "runs" / f"{stamp(start)}-n{network}"
    dest.mkdir(parents=True)
    zeek_logs(pcap, dest)
    data = GroundTruthRun(
        run_id=dest.name,
        scenario="normal_services",
        kind="benign",
        variant="internal_services",
        tool="benign-collector",
        source="pve-d2d3-benign",
        environment="pve-vmware-analogue",
        start_ts=datetime.fromtimestamp(start, UTC),
        end_ts=datetime.fromtimestamp(end, UTC),
    )
    (dest / "run.json").write_text(data.model_dump_json(indent=2) + "\n")
    report = qc_run(dest)
    outputs = Counter(
        (
            record.service,
            "ok" if record.success else "failed" if record.failed else "other",
        )
        for record in load_auth_records(dest)
    )
    # Derive auth evidence from Zeek records, not merely the workload exit code.
    summary = {
        "rows": {k: v["rows"] for k, v in report["logs"].items()},
        "coverage": report["coverage"],
        "flags": report["flags"],
        "auth": {f"{k}:{v}": n for (k, v), n in outputs.items()},
    }
    output(dest / "quality.json", summary)
    pcap.unlink()
    print(dest.name, json.dumps(summary), flush=True)
    if report["flags"] or not all(
        summary["rows"].get(family, 0) for family in FAMILIES
    ):
        raise ValueError(f"{dest.name}: unusable Zeek block; see quality.json")
    if not outputs["ssh", "ok"]:
        raise ValueError(f"{dest.name}: expected positive SSH activity")
    return dest


def closed_blocks(root):
    """Seed blocks and complete rounds that passed QC, oldest first."""
    seeds, rounds = [], {}
    for path in sorted((root / "runs").glob("*/quality.json")):
        summary = json.loads(path.read_text())
        if summary["flags"] or not summary["auth"].get("ssh:ok"):
            continue
        start, _, network = path.parent.name.partition("-n")
        if network:
            rounds.setdefault(start, []).append(path.parent)
        else:
            seeds.append(path.parent)
    return seeds, [r for r in rounds.values() if len(r) == len(NETWORKS)]


def take_over(old, unit, root):
    """Wait for the sequential campaign's last seed block, then replace it."""
    if (root / "runs").exists():
        return
    while len(seeds := closed_blocks(old)[0]) < SEEDS:
        state = subprocess.run(
            ["systemctl", "show", "-p", "ActiveState", "--value", unit],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        if state not in ("active", "activating"):
            raise RuntimeError(f"{unit} is {state} with {len(seeds)} seed blocks")
        output(root / "status.json", {"state": "waiting", "seed_blocks": len(seeds)})
        time.sleep(10)
    subprocess.run(["systemctl", "stop", unit], check=True)
    shutil.copytree(old / "models", root / "models", dirs_exist_ok=True)
    partial = root / "runs.partial"
    shutil.rmtree(partial, ignore_errors=True)
    for path in seeds[:SEEDS]:
        shutil.copytree(path, partial / path.name)
    partial.rename(root / "runs")


def calibrate(root, runs):
    adapt, report = partitions(runs)
    shutil.rmtree(root / "calibrated", ignore_errors=True)
    records = [
        GroundTruthRun.model_validate_json((path / "run.json").read_text())
        for path in report
    ]
    result = {
        "status": "complete",
        "environment": "pve-vmware-analogue",
        "deployment": "hold",
        "fit_blocks": [p.name for p in adapt[: len(adapt) // 3]],
        "calibration_blocks": [p.name for p in adapt[len(adapt) // 3 :]],
        "report_blocks": [p.name for p in report],
        "detectors": {},
    }
    for detector, preferred in CANDIDATES.items():
        result["detectors"][detector] = {"preferred_before_test": preferred, "arms": {}}
        for arm in ARMS:
            result["detectors"][detector]["arms"][arm] = calibrate_arm(
                root,
                detector,
                arm,
                adapt,
                report,
                records,
            )
    output(root / "result.json", result)


def calibrate_arm(root, detector, arm, adapt, report, records):
    destination = root / "calibrated" / detector / arm
    metadata = recalibrate_model(
        root / "models" / detector / arm, adapt, destination, fp_budget_per_day=1.0
    )
    validate_ml_only(destination, metadata)
    if metadata.stage != "staging":
        raise ValueError("calibration must never promote")
    # Networks share addresses, so alerts are grouped per block: grouping them
    # together would merge simultaneous false alerts from different networks.
    alerts, windows = {}, 0
    for path, record in zip(report, records, strict=True):
        snapshots = snapshots_for_run(detector, destination, path, metadata)
        windows += len(snapshots)
        hits = [
            event
            for event in score_two_component(destination, snapshots)
            if event.is_alert
        ]
        metrics = evaluate(
            build_ml_alerts(hits),
            hits,
            [record],
            {event.snapshot_id: "benign" for event in hits},
        )
        alerts[path.name] = metrics["alert_fp_per_day"]["count"]
    if not windows:
        raise ValueError(f"{detector}: holdout has no candidate windows")
    count, days = sum(alerts.values()), observed_days(records)
    low, high = poisson_rate_interval(count, days)
    return {
        "holdout_windows": windows,
        "calibration": metadata.calibration,
        "fp": {"count": count, "value": count / days, "ci_low": low, "ci_high": high},
        "fp_by_block": alerts,
        "days": days,
    }


def run_workload():
    """Keep the calibrated benign traffic running while the live stack is tested."""
    password = os.environ["NDR_LAB_SSH_PASSWORD"]
    key = guest(200, "cat", "/etc/ssh/ssh_host_ed25519_key.pub").stdout.strip()
    stop, counters, lock = Event(), Counter(), Lock()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    with ThreadPoolExecutor(max_workers=len(CLIENTS)) as pool:
        tasks = [
            pool.submit(workload, vmid, key, password, stop, counters, lock, False)
            for vmid in CLIENTS
        ]
        while not stop.wait(600) and not any(task.done() for task in tasks):
            with lock:
                print(json.dumps(counters, sort_keys=True), flush=True)
        stop.set()
        for task in tasks:
            task.result()


def campaign(root, smoke, after=None):
    os.umask(0o077)
    password = os.environ["NDR_LAB_SSH_PASSWORD"]
    if after:
        take_over(*after, root)
    # Network 0 may still be collecting while the clones are smoke tested.
    networks = NETWORKS[1:] if smoke else NETWORKS
    seeds, rounds = ([], []) if smoke else closed_blocks(root)
    if not smoke and len(seeds) != SEEDS:
        raise ValueError(f"need {SEEDS} seed blocks; got {len(seeds)}")
    keys = {
        net: guest(
            net * 1000 + 200, "cat", "/etc/ssh/ssh_host_ed25519_key.pub"
        ).stdout.strip()
        for net in networks
    }
    counters = {net: Counter() for net in networks}
    stop, lock = Event(), Lock()
    length = 50 if smoke else BLOCK_SECONDS
    pool, tasks = None, []
    for index in range(len(rounds), 1 if smoke else ROUNDS):
        if (
            not os.path.ismount("/mnt/hdd-other")
            or shutil.disk_usage(root).free < 10 * 2**30
        ):
            raise RuntimeError("PVE capture disk not mounted or under 10 GiB free")
        start = int(time.time())
        end = start + length
        status = {
            "round": index + 1,
            "rounds": ROUNDS,
            "round_start_utc": stamp(start),
            "round_end_utc": stamp(end),
        }
        output(root / "status.json", {"state": "collecting", **status})
        captures = {}
        try:
            for net in networks:
                pcap = root / f"{stamp(start)}-n{net}.pcap"
                bridge = f"vmbr1{net}" if net else "vmbr1"
                captures[net] = (start_capture(pcap, bridge), pcap)
            if pool is None:
                pool = ThreadPoolExecutor(max_workers=len(networks) * len(CLIENTS))
                tasks = [
                    pool.submit(
                        workload,
                        net * 1000 + vmid,
                        keys[net],
                        password,
                        stop,
                        counters[net],
                        lock,
                        smoke,
                    )
                    for net in networks
                    for vmid in CLIENTS
                ]
            while time.time() < end:
                for task in tasks:
                    if task.done():
                        task.result()
                time.sleep(min(3, max(0, end - time.time())))
            for proc, _ in captures.values():
                print(finish_capture(proc).strip(), flush=True)
            with lock:
                totals = {f"n{net}": dict(counts) for net, counts in counters.items()}
            output(
                root / "status.json",
                {"state": "replaying", **status, "workload": totals},
            )
            rounds.append(
                [
                    write_block(root, pcap, start, end, net)
                    for net, (_, pcap) in captures.items()
                ]
            )
        except BaseException:
            for proc, _ in captures.values():
                if proc.poll() is None:
                    proc.kill()
            raise
        finally:
            if pool and (smoke or index == ROUNDS - 1 or len(rounds) != index + 1):
                stop.set()
                pool.shutdown()
    if smoke:
        output(root / "status.json", {"state": "smoke_pass", "workload": totals})
        return
    runs = seeds + [path for blocks in rounds for path in blocks]
    output(root / "status.json", {"state": "calibrating", "closed_blocks": len(runs)})
    calibrate(root, runs)
    output(root / "status.json", {"state": "complete", "closed_blocks": len(runs)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, nargs="?")
    parser.add_argument(
        "--workload-only",
        action="store_true",
        help="only generate benign traffic on network 0, until stopped",
    )
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--after", nargs=2, metavar=("ROOT", "UNIT"))
    args = parser.parse_args()
    if args.workload_only:
        run_workload()
        raise SystemExit
    if args.root is None:
        parser.error("root is required")
    try:
        after = (Path(args.after[0]), args.after[1]) if args.after else None
        campaign(args.root, args.smoke, after)
    except Exception as exc:
        output(args.root / "status.json", {"state": "failed", "error": str(exc)})
        raise

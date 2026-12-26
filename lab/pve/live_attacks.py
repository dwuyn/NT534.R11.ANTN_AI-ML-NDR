#!/usr/bin/env python3
"""Run the D2/D3 live acceptance attacks from the PVE host.

Eight variants from ``docs/ai-ml-ndr/audits/pve-live-acceptance.md`` section 3
run three times each (24 runs) in an order shuffled by ``--seed``.  The source
container rotates over CT 210/211/212 (10.77.0.11-13) and every run is
executed through ``pct exec <vmid> --keep-env 0 -- ...`` on a client.  A new
run starts at least ``--gap`` seconds (default 300, one detection window)
after the previous run ends, and at least ``SOURCE_GAP`` after the previous run
of the same source, so two runs never share a window or a grouped alert.

The output is an append-only JSONL file; each line is one run and is fsynced,
so rerunning with the same seed and output file skips runs already recorded
and continues where the previous invocation stopped.  A failed run (missing
tool, ``pct`` failure, or timeout) is recorded with ``status: "failed"`` and
is excluded from recall by the evaluator.  Wrong-password tool exit codes
(hydra/curl/sshpass) are normal and are recorded as ``status: "ok"`` with the
tool's exit code.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import shlex
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from ndr.contracts import GroundTruthRun

VICTIM_IP = "10.77.0.10"
SERVICE_IP = "10.77.0.30"
CLIENT_IPS = ("10.77.0.11", "10.77.0.12", "10.77.0.13")
CLIENTS: tuple[tuple[str, int, str], ...] = (
    ("client1", 210, "10.77.0.11"),
    ("client2", 211, "10.77.0.12"),
    ("client3", 212, "10.77.0.13"),
)
LAB_ORDER = (VICTIM_IP, *CLIENT_IPS, SERVICE_IP)
LAB_IPS = frozenset(LAB_ORDER)

REPEATS = 3
DEFAULT_GAP = 300.0
#: One 15 min alert group, one 5 min detection window and 5 min of slack.
SOURCE_GAP = 1500.0
SSH_USER = "labadmin"
FAKE_PASSWORD_PREFIX = "lab-wrong"

VARIANTS = (
    "connect_ports",
    "service_sweep",
    "python_slow",
    "udp_ports",
    "ftp_slow",
    "ftp_users",
    "ssh_new_target",
    "ssh_openssh",
)
#: Provenance probes kept separate from the 24-run acceptance plan.  None of
#: these tools/parameter combinations is present in the D2/D3 training data.
UNSEEN_VARIANTS = (
    "nc_sweep",
    "nmap_fin",
    "ssh_user_spray",
    "ftp_raw_slow",
)
UNSEEN_REPEATS = 1
VARIANT_DETECTOR = {
    "connect_ports": "D2",
    "service_sweep": "D2",
    "python_slow": "D2",
    "udp_ports": "D2",
    "ftp_slow": "D3",
    "ftp_users": "D3",
    "ssh_new_target": "D3",
    "ssh_openssh": "D3",
    "nc_sweep": "D2",
    "nmap_fin": "D2",
    "ssh_user_spray": "D3",
    "ftp_raw_slow": "D3",
}
DETECTOR_SCENARIO = {"D2": "port_scan", "D3": "brute_force"}

# Planned duration and hard wall-clock timeout per variant.  The duration is
# only used for the dry-run estimate; recorded start/end are always measured.
ESTIMATED_DURATION: dict[str, float] = {
    "connect_ports": 205.0,
    "service_sweep": 65.0,
    "python_slow": 590.0,
    "udp_ports": 150.0,
    "ftp_slow": 590.0,
    "ftp_users": 60.0,
    "ssh_new_target": 120.0,
    "ssh_openssh": 420.0,
    "nc_sweep": 60.0,
    "nmap_fin": 60.0,
    "ssh_user_spray": 45.0,
    "ftp_raw_slow": 45.0,
}
RUN_TIMEOUT: dict[str, float] = {
    "connect_ports": 600.0,
    "service_sweep": 300.0,
    "python_slow": 900.0,
    "udp_ports": 900.0,
    "ftp_slow": 900.0,
    "ftp_users": 600.0,
    "ssh_new_target": 900.0,
    "ssh_openssh": 900.0,
    "nc_sweep": 300.0,
    "nmap_fin": 300.0,
    "ssh_user_spray": 300.0,
    "ftp_raw_slow": 300.0,
}
VICTIM_BY_VARIANT = {
    "connect_ports": VICTIM_IP,
    "service_sweep": VICTIM_IP,
    "python_slow": SERVICE_IP,
    "udp_ports": VICTIM_IP,
    "ftp_slow": VICTIM_IP,
    "ftp_users": VICTIM_IP,
    "ssh_new_target": SERVICE_IP,
    "ssh_openssh": VICTIM_IP,
    "nc_sweep": VICTIM_IP,
    "nmap_fin": VICTIM_IP,
    "ssh_user_spray": VICTIM_IP,
    "ftp_raw_slow": VICTIM_IP,
}

_RESULT_MARKER = "__NDR_LIVE_EXIT__="
_MISSING_MARKER = "__NDR_LIVE_MISSING__="


def assert_lab_target(ip: str) -> None:
    """Refuse any attack target outside the five lab IPs."""

    if ip not in LAB_IPS:
        raise ValueError(
            f"attack target {ip!r} is outside the 5 lab IPs {sorted(LAB_IPS)}"
        )


def validate_lab_targets(
    targets: Sequence[str], *, source_ip: str | None = None
) -> None:
    """Validate every target is one of the five lab IPs and not the source."""

    if not targets:
        raise ValueError("attack run has no targets")
    if source_ip is not None:
        assert_lab_target(source_ip)
    for target in targets:
        assert_lab_target(target)
        if source_ip is not None and target == source_ip:
            raise ValueError(f"source {source_ip!r} must not target itself")


@dataclass(frozen=True)
class RunPlan:
    """One seeded, executable live attack run."""

    index: int
    detector: str
    variant: str
    repeat: int
    client_name: str
    client_ct: int
    client_ip: str
    target_ips: tuple[str, ...]
    victim_ip: str
    guest_command: str
    required_tools: tuple[str, ...]
    timeout: float
    estimated_duration: float

    def __post_init__(self) -> None:
        validate_lab_targets(self.target_ips, source_ip=self.client_ip)
        assert_lab_target(self.victim_ip)

    @property
    def scenario(self) -> str:
        return DETECTOR_SCENARIO[self.detector]

    @property
    def run_id(self) -> str:
        return f"pve-live-{self.detector.lower()}-{self.variant}-{self.repeat}"

    @property
    def pct_argv(self) -> list[str]:
        return [
            "pct",
            "exec",
            str(self.client_ct),
            "--keep-env",
            "0",
            "--",
            "sh",
            "-c",
            _wrapped_script(self),
        ]


@dataclass(frozen=True)
class ExecutionResult:
    """Outcome of one executor invocation."""

    status: str  # "ok" or "failed"
    exit_code: int | None = None
    detail: str = ""


def _wrapped_script(plan: RunPlan) -> str:
    checks = " ".join(shlex.quote(tool) for tool in plan.required_tools)
    return (
        f'for _t in {checks}; do\n'
        f'  command -v "$_t" >/dev/null 2>&1 || '
        f'{{ echo "{_MISSING_MARKER}$_t" >&2; exit 90; }}\n'
        "done\n"
        "(\n"
        f"{plan.guest_command}\n"
        ")\n"
        "_ndr_rc=$?\n"
        f'echo "{_RESULT_MARKER}${{_ndr_rc}}"\n'
        "exit 0\n"
    )


def _rng(seed: int, variant: str, repeat: int, salt: str = "") -> random.Random:
    return random.Random(f"{seed}:{variant}:{repeat}:{salt}")


def _python_slow_command(seed: int, repeat: int) -> str:
    ports = _rng(seed, "python_slow", repeat, "ports").sample(
        range(49152, 65536), 40
    )
    script = (
        "import socket, sys, time\n"
        "target = sys.argv[1]\n"
        "ports = [int(value) for value in sys.argv[2:]]\n"
        "for index, port in enumerate(ports):\n"
        "    if index:\n"
        "        time.sleep(15)\n"
        "    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "    sock.settimeout(3)\n"
        "    try:\n"
        "        sock.connect((target, port))\n"
        "    except OSError:\n"
        "        pass\n"
        "    finally:\n"
        "        sock.close()\n"
    )
    args = " ".join(str(port) for port in ports)
    return f"python3 -c {shlex.quote(script)} {SERVICE_IP} {args}"


def _ftp_users_command(seed: int, repeat: int) -> str:
    rng = _rng(seed, "ftp_users", repeat, "users")
    users = [
        f"labprobe{index:02d}{rng.randrange(0x10000):04x}"
        for index in range(1, 31)
    ]
    quoted_users = " ".join(shlex.quote(user) for user in users)
    return (
        "uf=$(mktemp)\n"
        'trap \'rm -f "$uf"\' EXIT\n'
        f"printf '%s\\n' {quoted_users} > \"$uf\"\n"
        "hydra -I -L \"$uf\" -p "
        f"{shlex.quote(f'{FAKE_PASSWORD_PREFIX}-ftp-user')} "
        "-t 2 -f ftp://10.77.0.10\n"
        "rc=$?\n"
        "exit \"$rc\"\n"
    )


def _ssh_new_target_command() -> str:
    passwords = " ".join(
        shlex.quote(f"{FAKE_PASSWORD_PREFIX}-ssh-{index:02d}")
        for index in range(1, 41)
    )
    return (
        "pf=$(mktemp)\n"
        'trap \'rm -f "$pf"\' EXIT\n'
        f"printf '%s\\n' {passwords} > \"$pf\"\n"
        f"hydra -I -l {SSH_USER} -P \"$pf\" -t 2 -f ssh://{SERVICE_IP}\n"
        "rc=$?\n"
        "exit \"$rc\"\n"
    )


def _ftp_slow_command() -> str:
    return (
        "i=0\n"
        "rc=0\n"
        'while [ "$i" -lt 40 ]; do\n'
        '  i=$((i+1))\n'
        '  curl -sS --max-time 5 -u "'
        f"{SSH_USER}:{FAKE_PASSWORD_PREFIX}-ftp-$i\" "
        'ftp://10.77.0.10/ >/dev/null 2>&1\n'
        "  rc=$?\n"
        '  if [ "$i" -lt 40 ]; then sleep 15; fi\n'
        "done\n"
        'exit "$rc"\n'
    )


def _ssh_openssh_command() -> str:
    return (
        "kh=$(mktemp)\n"
        'trap \'rm -f "$kh"\' EXIT\n'
        "i=0\n"
        "rc=0\n"
        'while [ "$i" -lt 40 ]; do\n'
        '  i=$((i+1))\n'
        '  sshpass -p "'
        f"{FAKE_PASSWORD_PREFIX}-ssh-$i\" "
        "ssh -o PreferredAuthentications=password "
        "-o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 "
        '-o UserKnownHostsFile="$kh" -o GlobalKnownHostsFile=/dev/null '
        "-o StrictHostKeyChecking=accept-new -o ConnectTimeout=5 "
        f"{SSH_USER}@10.77.0.10 true\n"
        "  rc=$?\n"
        '  if [ "$i" -lt 40 ]; then sleep 10; fi\n'
        "done\n"
        'exit "$rc"\n'
    )


def _nc_sweep_command() -> str:
    ports = " ".join(
        str(port)
        for port in (
            23,
            25,
            53,
            110,
            111,
            135,
            139,
            389,
            445,
            993,
            995,
            1433,
            2375,
            3306,
            5432,
            5900,
            6379,
            9200,
            11211,
            27017,
        )
    )
    return (
        "for host in 10.77.0.10 10.77.0.30; do\n"
        f"  for port in {ports}; do\n"
        "    timeout 2 nc -w 1 \"$host\" \"$port\" </dev/null >/dev/null 2>&1 || true\n"
        "    sleep 0.1\n"
        "  done\n"
        "done\n"
        "exit 0\n"
    )


def _nmap_fin_command() -> str:
    return (
        "nmap -sF -Pn -n -p "
        "23,25,53,110,111,135,139,389,445,993,995,1433,2375,3306,5432,"
        "5900,6379,9200,11211,27017 --max-retries 1 --host-timeout 90s "
        "10.77.0.10 10.77.0.30"
    )


def _ssh_user_spray_command(seed: int, repeat: int) -> str:
    rng = _rng(seed, "ssh_user_spray", repeat, "users")
    users = [
        f"labspray{index:02d}{rng.randrange(0x10000):04x}"
        for index in range(1, 21)
    ]
    quoted_users = " ".join(shlex.quote(user) for user in users)
    return (
        "kh=$(mktemp)\n"
        'trap \'rm -f "$kh"\' EXIT\n'
        "rc=0\n"
        f"for user in {quoted_users}; do\n"
        "  sshpass -p \"lab-wrong-spray\" ssh -o PreferredAuthentications=password "
        "-o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 "
        "-o UserKnownHostsFile=\"$kh\" -o GlobalKnownHostsFile=/dev/null "
        "-o StrictHostKeyChecking=accept-new -o ConnectTimeout=5 "
        "\"$user@10.77.0.10\" true\n"
        "  rc=$?\n"
        "done\n"
        'exit "$rc"\n'
    )


def _ftp_raw_slow_command() -> str:
    script = (
        "import socket, time\n"
        "host = '10.77.0.10'\n"
        "for i in range(1, 21):\n"
        "    sock = None\n"
        "    try:\n"
        "        sock = socket.create_connection((host, 21), timeout=5)\n"
        "        sock.settimeout(5)\n"
        "        sock.recv(1024)\n"
        "        sock.sendall(('USER labraw%02d\\r\\n' % i).encode())\n"
        "        sock.recv(1024)\n"
        "        sock.sendall(('PASS lab-wrong-ftp-raw-%d\\r\\n' % i).encode())\n"
        "        sock.recv(1024)\n"
        "    except OSError:\n"
        "        pass\n"
        "    finally:\n"
        "        if sock is not None:\n"
        "            sock.close()\n"
        "    time.sleep(1.5)\n"
    )
    return f"python3 -c {shlex.quote(script)}"


def _guest_command(
    variant: str, seed: int, repeat: int, source_ip: str
) -> tuple[str, tuple[str, ...], tuple[str, ...]]:
    """Return ``(shell_command, targets, required_tools)`` for one variant."""

    match variant:
        case "nc_sweep":
            targets = (VICTIM_IP, SERVICE_IP)
            return (_nc_sweep_command(), targets, ("timeout", "nc"))
        case "nmap_fin":
            targets = (VICTIM_IP, SERVICE_IP)
            return (_nmap_fin_command(), targets, ("nmap",))
        case "ssh_user_spray":
            return (
                _ssh_user_spray_command(seed, repeat),
                (VICTIM_IP,),
                ("sshpass", "ssh"),
            )
        case "ftp_raw_slow":
            return (_ftp_raw_slow_command(), (VICTIM_IP,), ("python3",))
        case "connect_ports":
            return (
                f"nmap -sT -Pn -n --top-ports 200 --scan-delay 1s {VICTIM_IP}",
                (VICTIM_IP,),
                ("nmap",),
            )
        case "service_sweep":
            targets = tuple(ip for ip in LAB_ORDER if ip != source_ip)
            joined = " ".join(targets)
            return (
                (
                    "nmap -sS -Pn -n -p 22,80,443,3306,8080,9100 "
                    f"--scan-delay 2s {joined}"
                ),
                targets,
                ("nmap",),
            )
        case "python_slow":
            return (
                _python_slow_command(seed, repeat),
                (SERVICE_IP,),
                ("python3",),
            )
        case "udp_ports":
            return (
                f"nmap -sU -Pn -n --top-ports 50 --max-retries 1 {VICTIM_IP}",
                (VICTIM_IP,),
                ("nmap",),
            )
        case "ftp_slow":
            return (_ftp_slow_command(), (VICTIM_IP,), ("curl",))
        case "ftp_users":
            return (
                _ftp_users_command(seed, repeat),
                (VICTIM_IP,),
                ("hydra",),
            )
        case "ssh_new_target":
            return (
                _ssh_new_target_command(),
                (SERVICE_IP,),
                ("hydra",),
            )
        case "ssh_openssh":
            return (
                _ssh_openssh_command(),
                (VICTIM_IP,),
                ("sshpass", "ssh"),
            )
        case other:
            raise ValueError(f"unknown live variant: {other!r}")


def build_plan(
    *,
    seed: int = 0,
    gap: float = DEFAULT_GAP,
    variants: Sequence[str] = VARIANTS,
    repeats: int = REPEATS,
) -> list[RunPlan]:
    """Build the acceptance plan (24 runs) or a caller-selected variant set."""

    if gap < 0:
        raise ValueError("gap must be non-negative")
    if repeats < 1:
        raise ValueError("repeats must be at least 1")
    unknown = [variant for variant in variants if variant not in VARIANT_DETECTOR]
    if unknown:
        raise ValueError(f"unknown live variant: {unknown[0]!r}")
    combinations = [
        (variant, repeat)
        for variant in variants
        for repeat in range(1, repeats + 1)
    ]
    random.Random(seed).shuffle(combinations)

    plans: list[RunPlan] = []
    for index, (variant, repeat) in enumerate(combinations):
        client_name, client_ct, client_ip = CLIENTS[index % len(CLIENTS)]
        command, targets, tools = _guest_command(
            variant, seed, repeat, client_ip
        )
        plans.append(
            RunPlan(
                index=index,
                detector=VARIANT_DETECTOR[variant],
                variant=variant,
                repeat=repeat,
                client_name=client_name,
                client_ct=client_ct,
                client_ip=client_ip,
                target_ips=targets,
                victim_ip=VICTIM_BY_VARIANT[variant],
                guest_command=command,
                required_tools=tools,
                timeout=RUN_TIMEOUT[variant],
                estimated_duration=ESTIMATED_DURATION[variant],
            )
        )
    return plans


def estimated_total_seconds(plans: Sequence[RunPlan], gap: float) -> float:
    """Estimated wall-clock duration including the inter-run gaps."""

    clock = 0.0
    source_free: dict[str, float] = {}
    for index, plan in enumerate(plans):
        if index:
            clock += gap
        clock = max(clock, source_free.get(plan.client_ip, 0.0))
        clock += plan.estimated_duration
        source_free[plan.client_ip] = clock + SOURCE_GAP
    return clock


def _run_pct(plan: RunPlan) -> ExecutionResult:
    """Execute one plan through ``pct exec`` and classify its outcome."""

    try:
        process = subprocess.Popen(
            plan.pct_argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            start_new_session=True,
        )
    except OSError as exc:
        return ExecutionResult("failed", None, f"cannot start pct: {exc}")

    try:
        stdout, stderr = process.communicate(timeout=plan.timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            process.kill()
        process.communicate()
        return ExecutionResult("failed", None, f"timeout after {plan.timeout:g}s")

    if process.returncode != 0:
        detail = stderr.strip().splitlines()[-1:] or [""]
        return ExecutionResult(
            "failed",
            None,
            f"pct exec exit {process.returncode}: {detail[0][:200]}",
        )
    match = re.search(rf"{re.escape(_RESULT_MARKER)}(-?\d+)", stdout)
    if match is None:
        return ExecutionResult(
            "failed", None, f"missing tool exit marker; stderr={stderr[:200]}"
        )
    return ExecutionResult("ok", int(match.group(1)), "")


def _parse_iso(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.strip())
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _read_recorded(path: Path) -> tuple[set[tuple[str, int]], dict[str, float]]:
    """Recorded runs and the latest end time of each source."""

    if not path.is_file():
        return set(), {}
    recorded: set[tuple[str, int]] = set()
    last_end: dict[str, float] = {}
    for lineno, line in enumerate(
        path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
            key = (str(record["variant"]), int(record["repeat"]))
            run = record["run"]
            end_ts = _parse_iso(str(run["end_ts"])).timestamp()
            source = str(run["attacker_ip"])
        except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            raise ValueError(f"{path}:{lineno}: invalid live run record: {exc}") from exc
        recorded.add(key)
        last_end[source] = max(end_ts, last_end.get(source, end_ts))
    return recorded, last_end


def _append_record(path: Path, record: dict[str, Any]) -> None:
    line = json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
    with path.open("a", encoding="utf-8") as handle:
        handle.write(line)
        handle.flush()
        os.fsync(handle.fileno())


def execute_plans(
    plans: Sequence[RunPlan],
    *,
    out: Path,
    gap: float = DEFAULT_GAP,
    executor: Callable[[RunPlan], ExecutionResult] = _run_pct,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
    echo: Callable[[str], None] = print,
) -> list[dict[str, Any]]:
    """Execute pending plans, append records, and honour the inter-run gap.

    Runs already present in ``out`` (matched by ``variant`` and ``repeat``)
    are skipped.  The wait before a pending run is measured from the
    latest recorded ``end_ts`` so a restart still respects the gap.
    """

    if gap < 0:
        raise ValueError("gap must be non-negative")
    for plan in plans:
        validate_lab_targets(plan.target_ips, source_ip=plan.client_ip)
    out.parent.mkdir(parents=True, exist_ok=True)

    recorded, last_end = _read_recorded(out)
    new_records: list[dict[str, Any]] = []
    for plan in plans:
        key = (plan.variant, plan.repeat)
        if key in recorded:
            echo(f"[skip] {plan.run_id}: already recorded")
            continue
        if last_end:
            ready = max(last_end.values()) + gap
            if plan.client_ip in last_end:
                ready = max(ready, last_end[plan.client_ip] + SOURCE_GAP)
            wait = ready - clock()
            if wait > 0:
                sleep(wait)
        start_ts = clock()
        result = executor(plan)
        end_ts = clock()
        end_ts = max(end_ts, start_ts)
        status = result.status if result.status in {"ok", "failed"} else "failed"
        run = GroundTruthRun(
            run_id=plan.run_id,
            scenario=plan.scenario,
            kind="attack",
            variant=plan.variant,
            start_ts=datetime.fromtimestamp(start_ts, tz=UTC),
            end_ts=datetime.fromtimestamp(end_ts, tz=UTC),
            attacker_ip=plan.client_ip,
            victim_ip=plan.victim_ip,
            tool="pve-live",
            source="pve-live",
            expected_detection=[plan.detector],
            environment="pve",
            notes=(
                f"repeat={plan.repeat}; status={status}; "
                f"exit_code={result.exit_code}; ct={plan.client_ct}; "
                f"targets={','.join(plan.target_ips)}"
            ),
        )
        record = {
            "status": status,
            "exit_code": result.exit_code,
            "detector": plan.detector,
            "variant": plan.variant,
            "repeat": plan.repeat,
            "run": run.model_dump(mode="json"),
        }
        _append_record(out, record)
        new_records.append(record)
        recorded.add(key)
        last_end[plan.client_ip] = end_ts
        echo(
            f"[run] {plan.run_id} client={plan.client_name}({plan.client_ip}) "
            f"status={status} exit_code={result.exit_code}"
        )
    return new_records


def print_plan(
    plans: Sequence[RunPlan], *, gap: float, stream: Any = sys.stdout
) -> None:
    """Print the dry-run plan and its estimated total duration."""

    for plan in plans:
        print(
            f"[{plan.index:02d}] {plan.detector}/{plan.variant} "
            f"repeat={plan.repeat} source={plan.client_name} "
            f"ct={plan.client_ct} ip={plan.client_ip} "
            f"victim={plan.victim_ip} targets={','.join(plan.target_ips)} "
            f"est={plan.estimated_duration:.0f}s timeout={plan.timeout:.0f}s",
            file=stream,
        )
        print(f"     cmd: {shlex.join(plan.pct_argv)}", file=stream)
    total = estimated_total_seconds(plans, gap)
    print(
        f"estimated total: {total:.0f} s ({total / 3600.0:.2f} h) "
        f"for {len(plans)} runs with gap {gap:.0f} s",
        file=stream,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--gap", type=float, default=DEFAULT_GAP)
    parser.add_argument(
        "--suite",
        choices=("acceptance", "unseen"),
        default="acceptance",
        help="acceptance: 24 frozen runs; unseen: generalization probes",
    )
    parser.add_argument(
        "--variants",
        help="comma-separated variant names to run instead of the suite list",
    )
    parser.add_argument(
        "--repeats",
        type=int,
        default=None,
        help="repeats per variant (default: acceptance=3, unseen=1)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("data/pve-live/attacks.jsonl"),
        help="append-only JSONL output path",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="print the plan and estimated time without executing",
    )
    args = parser.parse_args(argv)

    suite_variants = UNSEEN_VARIANTS if args.suite == "unseen" else VARIANTS
    default_repeats = UNSEEN_REPEATS if args.suite == "unseen" else REPEATS
    variants: Sequence[str] = suite_variants
    if args.variants:
        variants = tuple(
            name.strip() for name in args.variants.split(",") if name.strip()
        )
        if not variants:
            parser.error("--variants must name at least one variant")
    repeats = default_repeats if args.repeats is None else args.repeats
    try:
        plans = build_plan(
            seed=args.seed,
            gap=args.gap,
            variants=variants,
            repeats=repeats,
        )
    except ValueError as exc:
        parser.error(str(exc))
    if args.dry_run:
        print_plan(plans, gap=args.gap, stream=sys.stdout)
        return 0
    if os.geteuid() != 0:
        parser.error("live attacks must run as root on the PVE host")
    execute_plans(plans, out=args.out, gap=args.gap)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

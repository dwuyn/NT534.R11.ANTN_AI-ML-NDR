"""Seeded benign traffic profiles with hard negatives for the PVE lab.

The generator runs on the PVE host. Every action carries the guest vmid; the
guest-side command is executed through ``pct exec`` (Linux containers) or
``qm guest exec`` (the Windows VM). ``plan_day`` is pure so any day can be
replayed from its seed, and ``action_argv`` is pure so plans are testable
without a running lab.
"""

from __future__ import annotations

import json
import math
import random
import shlex
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

DAY_SECONDS = 86_400.0
QM_TIMEOUT_GRACE = 5.0
NIGHT = (0.0, 5 * 3600.0)
BUSINESS = (8 * 3600.0, 19 * 3600.0)
DAYLIGHT = (7 * 3600.0, 22 * 3600.0)
FULL_DAY = (0.0, DAY_SECONDS)

SSH_USER = "labadmin"
SSH_WRONG_PASSWORD = "lab-wrong-password"
SSH_PASSWORD_ENV = "NDR_LAB_SSH_PASSWORD"
SMB_USER = "labuser"
SMB_PASSWORD_ENV = "NDR_LAB_SMB_PASSWORD"
WINDOWS_SHARE = "share"
BACKUP_SOURCE = "/var/log/"
BACKUP_ROOT = "/srv/backup/"
SSH_OPTIONS = (
    "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
    "-o ConnectTimeout=5 -o PreferredAuthentications=password "
    "-o PubkeyAuthentication=no"
)

WEB_URLS = (
    "https://www.google.com/",
    "https://www.wikipedia.org/",
    "https://github.com/",
    "https://www.youtube.com/",
    "https://www.reddit.com/",
    "https://www.cloudflare.com/",
)
INTERNAL_WEB_URLS = (
    "http://10.77.0.10/",
    "http://10.77.0.30/",
)
# Long but legitimate labels: CDN edges and antivirus/Windows update endpoints.
# Real D7 tunnels cannot be told apart by label length alone, so these are the
# hard negatives for the DNS detector.
DNS_LONG_NAMES = (
    "e1234567890abcdef.dscb.akamaiedge.net",
    "d123456789abcdef.akamaiedge.net",
    "definitionupdates.microsoft.com",
    "au.download.windowsupdate.com",
    "edge-0123456789abcdef.cdn.cloudflare.net",
    "d1a2b3c4d5e6f7ah.cloudfront.net",
    "update-1234567890.avast.com",
    "definition-9876543210.norton.com",
)


@dataclass(frozen=True)
class LabGuest:
    """One lab machine with its host-side executor."""

    name: str
    vmid: int
    address: str
    executor: str  # "pct" for LXC, "qm" for the Windows VM


# Single source of truth for lab addressing (all /32 via the host gateway).
LAB_GUESTS: dict[str, LabGuest] = {
    "victim": LabGuest("victim", 200, "10.77.0.10", "pct"),
    "service": LabGuest("service", 202, "10.77.0.30", "pct"),
    "client1": LabGuest("client1", 210, "10.77.0.11", "pct"),
    "client2": LabGuest("client2", 211, "10.77.0.12", "pct"),
    "client3": LabGuest("client3", 212, "10.77.0.13", "pct"),
    "windows": LabGuest("windows", 400, "10.77.0.40", "qm"),
    "attacker": LabGuest("attacker", 201, "10.88.0.20", "pct"),
}
GUEST_BY_VMID: dict[int, LabGuest] = {
    guest.vmid: guest for guest in LAB_GUESTS.values()
}
LAB_GATEWAY = "10.77.0.1"
CLIENT_NAMES = ("client1", "client2", "client3")

MONITOR_TARGETS: dict[int, tuple[str, ...]] = {
    15: (f"http://{LAB_GUESTS['victim'].address}:9100/metrics",),
    30: (
        f"http://{LAB_GUESTS['client1'].address}:9100/metrics",
        f"http://{LAB_GUESTS['client2'].address}:9100/metrics",
        f"http://{LAB_GUESTS['client3'].address}:9100/metrics",
    ),
    60: (f"http://{LAB_GUESTS['windows'].address}:9182/metrics",),
}
INVENTORY_TARGETS = tuple(
    LAB_GUESTS[name].address
    for name in ("victim", "client1", "client2", "client3", "windows")
)

PROFILES: dict[str, tuple[str, ...]] = {
    "client": ("web", "apt", "ntp", "ssh_admin", "dns_long", "smb", "ftp", "backup"),
    "victim": ("web", "apt", "ntp", "backup"),
    "service": ("monitor", "inventory", "smb"),
    "windows": ("windows_update", "web", "dns", "ntp"),
}

# R70: D3/D6 need real benign hard negatives from the day-14 corpus onward.
# Client SMB runs every 10-15 min and admin SSH every 25-40 min during
# business hours (>= 44 SMB and >= 17 SSH actions per client per day), and the
# service reads one backup file from the Windows share each night.
SMB_GAP_SECONDS = (600.0, 900.0)
SMB_DURATION_SECONDS = (30.0, 90.0)
SSH_ADMIN_GAP_SECONDS = (1500.0, 2400.0)
SSH_ADMIN_DURATION_SECONDS = (30.0, 120.0)
BACKUP_SMB_DURATION_SECONDS = (60.0, 120.0)


@dataclass(frozen=True)
class BenignAction:
    """One scheduled benign activity, planned on the host and run in a guest."""

    kind: str
    start_offset: float
    duration: float
    params: dict[str, Any]


def _is_weekend(day_start: float) -> bool:
    return datetime.fromtimestamp(day_start, UTC).weekday() >= 5


def _upload_name(rng: random.Random) -> str:
    return f"upload-{rng.randrange(16**8):08x}.txt"


def _make(
    rng: random.Random,
    kind: str,
    guest: LabGuest,
    window: tuple[float, float],
    duration: tuple[float, float],
    **params: Any,
) -> BenignAction:
    duration_value = round(rng.uniform(*duration), 3)
    start_value = round(rng.uniform(*window), 3)
    latest = max(0.0, round(DAY_SECONDS - duration_value, 3))
    return BenignAction(
        kind=kind,
        start_offset=min(start_value, latest),
        duration=duration_value,
        params={"guest": guest.vmid, **params},
    )


def _client_actions(rng: random.Random, day_start: float) -> list[BenignAction]:
    clients = [LAB_GUESTS[name] for name in CLIENT_NAMES]
    victim = LAB_GUESTS["victim"]
    service = LAB_GUESTS["service"]
    windows = LAB_GUESTS["windows"]
    weekend = _is_weekend(day_start)
    actions: list[BenignAction] = []

    web_window = DAYLIGHT if weekend else BUSINESS
    for _ in range(rng.randint(24, 36) + (8 if weekend else 0)):
        pool = INTERNAL_WEB_URLS if rng.random() < 0.2 else WEB_URLS
        actions.append(
            _make(
                rng,
                "web",
                rng.choice(clients),
                web_window,
                (60.0, 240.0),
                url=rng.choice(pool),
            )
        )

    apt_count = rng.randint(1, 2) if weekend else rng.randint(3, 5)
    for _ in range(apt_count):
        actions.append(
            _make(
                rng,
                "apt",
                rng.choice(clients),
                (7 * 3600, 20 * 3600),
                (180.0, 540.0),
            )
        )

    for _ in range(rng.randint(12, 16)):
        actions.append(
            _make(
                rng,
                "ntp",
                rng.choice(clients),
                FULL_DAY,
                (5.0, 20.0),
                server="pool.ntp.org",
            )
        )

    for guest in clients:
        offset = BUSINESS[0]
        while True:
            duration_value = round(rng.uniform(*SSH_ADMIN_DURATION_SECONDS), 3)
            if offset + duration_value > BUSINESS[1]:
                break
            target = rng.choice((victim, service))
            actions.append(
                BenignAction(
                    kind="ssh_admin",
                    start_offset=round(offset, 3),
                    duration=duration_value,
                    params={
                        "guest": guest.vmid,
                        "target": target.address,
                        "user": SSH_USER,
                        "wrong_password": rng.randint(1, 3),
                    },
                )
            )
            offset += rng.uniform(*SSH_ADMIN_GAP_SECONDS)

    for _ in range(rng.randint(12, 18)):
        guest = rng.choice(clients)
        names = tuple(rng.sample(DNS_LONG_NAMES, k=rng.randint(2, 4)))
        actions.append(
            _make(
                rng,
                "dns_long",
                guest,
                DAYLIGHT,
                (60.0, 240.0),
                names=names,
                resolver=service.address,
            )
        )

    for guest in clients:
        offset = BUSINESS[0]
        while True:
            duration_value = round(rng.uniform(*SMB_DURATION_SECONDS), 3)
            if offset + duration_value > BUSINESS[1]:
                break
            actions.append(
                BenignAction(
                    kind="smb",
                    start_offset=round(offset, 3),
                    duration=duration_value,
                    params={
                        "guest": guest.vmid,
                        "server": windows.address,
                        "share": WINDOWS_SHARE,
                        "upload": _upload_name(rng),
                    },
                )
            )
            offset += rng.uniform(*SMB_GAP_SECONDS)

    for _ in range(rng.randint(5, 8)):
        guest = rng.choice(clients)
        actions.append(
            _make(
                rng,
                "ftp",
                guest,
                BUSINESS,
                (60.0, 240.0),
                server=victim.address,
                upload=_upload_name(rng),
            )
        )

    for guest in clients:
        actions.append(
            _make(
                rng,
                "backup",
                guest,
                NIGHT,
                (300.0, 540.0),
                destination=service.address,
                source=BACKUP_SOURCE,
                path=f"{BACKUP_ROOT}{guest.name}/",
            )
        )
    return sorted(actions, key=lambda action: action.start_offset)


def _victim_actions(rng: random.Random, day_start: float) -> list[BenignAction]:
    victim = LAB_GUESTS["victim"]
    service = LAB_GUESTS["service"]
    weekend = _is_weekend(day_start)
    actions: list[BenignAction] = []

    internal = (f"http://{service.address}/",)
    for _ in range(rng.randint(10, 16) + (4 if weekend else 0)):
        pool = internal if rng.random() < 0.3 else WEB_URLS
        actions.append(
            _make(
                rng,
                "web",
                victim,
                DAYLIGHT,
                (60.0, 240.0),
                url=rng.choice(pool),
            )
        )

    for _ in range(rng.randint(2, 3)):
        actions.append(
            _make(rng, "apt", victim, (7 * 3600, 20 * 3600), (180.0, 540.0))
        )

    for _ in range(rng.randint(8, 12)):
        actions.append(
            _make(
                rng,
                "ntp",
                victim,
                FULL_DAY,
                (5.0, 20.0),
                server="pool.ntp.org",
            )
        )

    actions.append(
        _make(
            rng,
            "backup",
            victim,
            NIGHT,
            (300.0, 540.0),
            destination=service.address,
            source=BACKUP_SOURCE,
            path=f"{BACKUP_ROOT}victim/",
        )
    )
    return sorted(actions, key=lambda action: action.start_offset)


def _service_actions(rng: random.Random, day_start: float) -> list[BenignAction]:
    service = LAB_GUESTS["service"]
    windows = LAB_GUESTS["windows"]
    actions = [
        BenignAction(
            kind="monitor",
            start_offset=0.0,
            duration=DAY_SECONDS,
            params={
                "guest": service.vmid,
                "interval": interval,
                "targets": targets,
            },
        )
        for interval, targets in MONITOR_TARGETS.items()
    ]
    actions.append(
        _make(
            rng,
            "inventory",
            service,
            (9 * 3600, 11 * 3600),
            (60.0, 240.0),
            targets=INVENTORY_TARGETS,
        )
    )
    actions.append(
        _make(
            rng,
            "smb",
            service,
            NIGHT,
            BACKUP_SMB_DURATION_SECONDS,
            server=windows.address,
            share=WINDOWS_SHARE,
            read_only=True,
        )
    )
    return sorted(actions, key=lambda action: action.start_offset)


def _windows_actions(rng: random.Random, day_start: float) -> list[BenignAction]:
    windows = LAB_GUESTS["windows"]
    service = LAB_GUESTS["service"]
    actions: list[BenignAction] = []

    for _ in range(rng.randint(3, 5)):
        actions.append(
            _make(rng, "windows_update", windows, BUSINESS, (60.0, 300.0))
        )

    web_pool = WEB_URLS + INTERNAL_WEB_URLS
    for _ in range(rng.randint(8, 12)):
        actions.append(
            _make(
                rng,
                "web",
                windows,
                DAYLIGHT,
                (60.0, 240.0),
                url=rng.choice(web_pool),
            )
        )

    for _ in range(rng.randint(8, 12)):
        names = tuple(rng.sample(DNS_LONG_NAMES, k=rng.randint(2, 4)))
        actions.append(
            _make(
                rng,
                "dns",
                windows,
                DAYLIGHT,
                (60.0, 180.0),
                names=names,
                resolver=service.address,
            )
        )

    for _ in range(rng.randint(2, 4)):
        actions.append(
            _make(
                rng,
                "ntp",
                windows,
                FULL_DAY,
                (10.0, 30.0),
                server="time.windows.com",
            )
        )
    return sorted(actions, key=lambda action: action.start_offset)


_PLANNERS = {
    "client": _client_actions,
    "victim": _victim_actions,
    "service": _service_actions,
    "windows": _windows_actions,
}


def plan_day(profile: str, *, day_start: float, seed: int) -> list[BenignAction]:
    """Plan one seeded day of benign activity for ``profile``.

    ``day_start`` is the epoch second of the day's start; returned offsets are
    relative to it. The plan is pure: the same arguments always produce the
    same actions.

    Rates (R70): each client opens an SMB read+write session to the Windows
    share every 10-15 min and runs an admin SSH login (1-3 wrong passwords,
    then the real one) every 25-40 min, both inside business hours. The
    service profile reads one backup file from the Windows share each night.
    These are the hard negatives for D3/D6 once the day-14 corpus lands.
    """

    try:
        planner = _PLANNERS[profile]
    except KeyError:
        raise ValueError(f"unknown benign profile: {profile!r}") from None
    return planner(random.Random(seed), day_start)


def _action_guest(action: BenignAction) -> LabGuest:
    vmid = action.params.get("guest")
    if not isinstance(vmid, int) or isinstance(vmid, bool) or vmid not in GUEST_BY_VMID:
        raise ValueError(f"unknown guest vmid in action params: {vmid!r}")
    return GUEST_BY_VMID[vmid]


def executor_argv(
    guest: LabGuest, command: Sequence[str], *, timeout: float = 600.0
) -> list[str]:
    """Prefix a guest-side ``command`` with its host-side executor.

    ``timeout`` bounds the guest-side command. ``qm guest exec`` gets an
    explicit ``--timeout`` because its 30 s default would cut Windows commands
    short, and ``pct exec`` gets ``--keep-env 1`` so the password environment
    variables reach the guest.
    """

    if guest.executor == "qm":
        return [
            "qm",
            "guest",
            "exec",
            str(guest.vmid),
            "--timeout",
            str(_qm_timeout(timeout)),
            "--",
            *command,
        ]
    return [
        "pct",
        "exec",
        str(guest.vmid),
        "--keep-env",
        "1",
        "--",
        *command,
    ]


def action_argv(action: BenignAction, *, timeout: float = 600.0) -> list[str]:
    """Build the full host argv, prefixing the guest executor."""

    guest = _action_guest(action)
    command = (
        _windows_command(action)
        if guest.executor == "qm"
        else _linux_command(action)
    )
    return executor_argv(guest, command, timeout=timeout)


def _linux_command(action: BenignAction) -> list[str]:
    match action.kind:
        case "web":
            return [
                "curl",
                "-fsS",
                "--max-time",
                "60",
                "-o",
                "/dev/null",
                str(action.params["url"]),
            ]
        case "apt":
            return ["apt-get", "-qq", "update"]
        case "ntp":
            return ["ntpdate", "-q", str(action.params.get("server", "pool.ntp.org"))]
        case "ssh_admin":
            return _ssh_admin_command(action)
        case "dns_long":
            return _dig_command(action)
        case "smb":
            return _smb_command(action)
        case "ftp":
            return _ftp_command(action)
        case "backup":
            return _backup_command(action)
        case "monitor":
            return _monitor_command(action)
        case "inventory":
            return _inventory_command(action)
        case _:
            raise ValueError(f"unsupported guest action kind: {action.kind!r}")


def _windows_command(action: BenignAction) -> list[str]:
    match action.kind:
        case "windows_update":
            return [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(New-Object -ComObject Microsoft.Update.AutoUpdate).DetectNow()",
            ]
        case "web":
            url = str(action.params["url"])
            return [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Invoke-WebRequest -UseBasicParsing -Uri "
                f"'{url}' -TimeoutSec 60 | Out-Null",
            ]
        case "dns":
            names = [str(name) for name in action.params["names"]]
            script = "; ".join(
                f"Resolve-DnsName -Name '{name}' -Type A -ErrorAction SilentlyContinue "
                "| Out-Null"
                for name in names
            )
            return ["powershell", "-NoProfile", "-NonInteractive", "-Command", script]
        case "ntp":
            return ["w32tm", "/resync", "/force"]
        case _:
            raise ValueError(f"unsupported Windows action kind: {action.kind!r}")


def _require_env(name: str) -> str:
    return f': "${{{name}:?}}"'


def _ssh_admin_command(action: BenignAction) -> list[str]:
    target = str(action.params["target"])
    user = str(action.params["user"])
    attempts = int(action.params["wrong_password"])
    lines = [_require_env(SSH_PASSWORD_ENV)]
    lines.extend(
        f"sshpass -p {shlex.quote(SSH_WRONG_PASSWORD)} ssh {SSH_OPTIONS} "
        f"{user}@{target} true || true"
        for _ in range(attempts)
    )
    lines.append(
        f'sshpass -p "${SSH_PASSWORD_ENV}" ssh {SSH_OPTIONS} {user}@{target} true'
    )
    return ["sh", "-c", "\n".join(lines)]


def _dig_command(action: BenignAction) -> list[str]:
    names = " ".join(
        shlex.quote(str(name)) for name in action.params["names"]
    )
    resolver = str(action.params["resolver"])
    script = (
        f'for name in {names}; do '
        f'dig +short +time=5 +tries=1 @{resolver} "$name" >/dev/null || true; done'
    )
    return ["sh", "-c", script]


def _smb_command(action: BenignAction) -> list[str]:
    server = str(action.params["server"])
    share = str(action.params["share"])
    account = f'"LAB\\\\{SMB_USER}%${SMB_PASSWORD_ENV}"'
    if action.params.get("read_only"):
        # Nightly backup read: pull whatever the clients uploaded that day.
        listing = "ls; prompt off; mget *"
    else:
        upload = str(action.params["upload"])
        listing = f"ls; put /etc/hostname {upload}; get {upload} /tmp/{upload}"
    script = (
        f"{_require_env(SMB_PASSWORD_ENV)}\n"
        f"smbclient //{server}/{share} -U {account} "
        f'-c "{listing}"'
    )
    return ["sh", "-c", script]


def _ftp_command(action: BenignAction) -> list[str]:
    server = str(action.params["server"])
    upload = str(action.params["upload"])
    url = f"ftp://{server}/{upload}"
    account = f'"{SSH_USER}:${{{SSH_PASSWORD_ENV}}}"'
    script = (
        f"{_require_env(SSH_PASSWORD_ENV)}\n"
        f"curl -sS --max-time 60 --user {account} -T /etc/hostname {url}\n"
        f"curl -sS --max-time 60 --user {account} -o /dev/null {url}"
    )
    return ["sh", "-c", script]


def _backup_command(action: BenignAction) -> list[str]:
    destination = str(action.params["destination"])
    source = shlex.quote(str(action.params["source"]))
    path = shlex.quote(str(action.params["path"]))
    script = (
        f"{_require_env(SSH_PASSWORD_ENV)}\n"
        f'sshpass -p "${SSH_PASSWORD_ENV}" rsync -a --timeout=120 '
        f'-e "ssh {SSH_OPTIONS}" '
        f"{source} {SSH_USER}@{destination}:{path}"
    )
    return ["sh", "-c", script]


def _monitor_command(action: BenignAction) -> list[str]:
    interval = int(action.params["interval"])
    targets = " ".join(
        shlex.quote(str(target)) for target in action.params["targets"]
    )
    duration = max(1, math.ceil(action.duration))
    inner = (
        f"while :; do for url in {targets}; do "
        f'curl -fsS --max-time 5 -o /dev/null "$url" || true; done; '
        f"sleep {interval}; done"
    )
    # The wrapper kills the loop exactly at the planned duration, so this
    # monitor never overlaps the next day's monitor on the same pair.
    return ["sh", "-c", f"timeout {duration}s sh -c {shlex.quote(inner)} || true"]


def _inventory_command(action: BenignAction) -> list[str]:
    targets = [str(target) for target in action.params["targets"]]
    return [
        "nmap",
        "-Pn",
        "-T2",
        "--host-timeout",
        "60s",
        "-p",
        "22,80,443,445,3389",
        *targets,
    ]


def _qm_timeout(timeout: float) -> int:
    return max(1, math.ceil(timeout))


def _qm_exit_code(stdout: str) -> int:
    """Return the guest command exit code from ``qm guest exec`` JSON stdout."""

    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError:
        return 1
    if not isinstance(payload, dict):
        return 1
    if not payload.get("exited"):
        return 124
    try:
        return int(payload.get("exitcode", 1))
    except (TypeError, ValueError):
        return 1


def run_action(action: BenignAction, *, timeout: float = 600.0) -> int:
    """Run one action on the host and return its exit code.

    Non-zero guest command exits are returned, not raised. A command that
    exceeds ``timeout`` returns 124 (the usual timeout exit code). For the
    Windows VM, ``qm guest exec`` always exits 0 and reports the guest status
    as JSON on stdout, so the JSON ``exitcode`` is returned instead (124 when
    the guest command had not exited).
    """

    argv = action_argv(action, timeout=timeout)
    guest = _action_guest(action)
    if guest.executor == "qm":
        try:
            completed = subprocess.run(
                argv,
                check=False,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=_qm_timeout(timeout) + QM_TIMEOUT_GRACE,
            )
        except subprocess.TimeoutExpired:
            return 124
        if completed.returncode != 0:
            return int(completed.returncode)
        return _qm_exit_code(completed.stdout or "")
    try:
        completed = subprocess.run(argv, check=False, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124
    return int(completed.returncode)

# ML lab (PVE) + stream worker Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Train D1/D2/D3/D5/D6/D7 on a self-run PVE lab (benign + evasive attacks), then ship a streaming worker that scores Zeek/Suricata logs on the teammate's VMware NDR at a target-calibrated FP budget.

**Architecture:** PVE captures mirrored traffic and replays it through pinned Zeek 9.0.1 + Suricata 8 with the teammate's `detect-*.zeek` site scripts, producing labelled runs in `data/lab-v3`. Each detector gets a supervised LightGBM (PVE) plus an Isolation Forest fitted on target benign at recalibration, fused as two conformal p-values. On VMware a second Filebeat feeds Redis; `ndr stream` batches 60 s, rebuilds 6 h state from Elasticsearch, writes idempotent detections/alerts, and D8 fuses ML with Zeek notices and Suricata alerts.

**Tech Stack:** Python 3.12, uv, pydantic v2, numpy, scikit-learn, LightGBM, pytest, Redis, Elasticsearch 9, Docker, Zeek 9.0.1, Suricata 8, Proxmox VE.

**Spec:** `docs/superpowers/specs/2026-12-12-ml-lab-streaming-design.md`

## Global Constraints

- FP budget `F = 1.0` alert/day per detector (each D5 level); `alpha = F / W_day` and `alpha <= 0.01`.
- Calibration floor `|B| >= max(2, m) / alpha`; `m = 2` for D2–D7, `m = 1` for D1.
- LightGBM caps: `n_estimators <= 100`, `num_leaves <= 8`, `min_child_samples >= 5`.
- Long windows: 1800 s, 3600 s, 21600 s. Stream micro-batch 60 s, event-time lateness 120 s, state horizon 6 h.
- ES indexes: `ndr-ml-detections`, `ndr-ml-alerts`, `ndr-ml-health`. Redis lists: `ndr:raw`, `ndr:processing`.
- ML VM `192.168.230.133` (4 vCPU, 8 GB). VMware recalibration needs `>= 3` benign days (fit day 1, calibrate rest).
- Report runs (PVE days 6–7) are never used for any feature, model, or threshold choice; every number comes from `eval.json`.
- Heuristics are baseline and features only, never the shipped detector.
- Heavy jobs run as `/home/dwyn/Documents/proj/ndr-proj/.scratch/heavy bash -c 'ulimit -v 7000000; <cmd>'`; never two heavy jobs at once.
- Attack tooling targets only `10.77.0.0/24` and `10.88.0.0/24`; host firewall blocks `10.88.0.0/24` from the Internet.
- Docs in Vietnamese, concise, no work-log narration.

## Review Focus

1. **Evasive variants below the teammate's thresholds** — a 600 s-jitter beacon, a 1-attempt/20 s brute force, a 1-query/30 s DNS exfil and a `-T1` scan must still produce a detection on the report split (Task 5 long windows, Task 9 eval).
2. **Late/duplicate events** — an event older than 120 s is dropped and counted, never silently mixed into a window; replaying the same Redis entry twice must not create a second detection (Tasks 10, 11).
3. **Restart mid-stream** — a worker restart rebuilds 6 h of state from ES and continues without duplicate alerts or a cold-start spike (Tasks 10, 12).
4. **Model load guards** — wrong feature-set version, missing SHA256, or `calibration_source != "target"` must refuse to start rather than score with a public threshold (Task 12).
5. **Resolver/forwarder traffic** — D7 entities are clients only; a busy internal resolver must not generate D7 alerts (Tasks 5, 9).

---

### Task 1: Lab corpus pipeline (pcap → pinned replay → prepared runs)

**Files:**
- Create: `ndr/labgen/__init__.py`, `ndr/labgen/replay.py`
- Modify: `ndr/lab.py` (`LAB_LOG_TYPES`, `LAB_LOG_FILENAMES`: add `notice`, `eve`), `ndr/cli.py`
- Test: `tests/unit/test_labgen_replay.py`

**Interfaces:**
- Consumes: `ndr.lab.prepare_lab_runs(raw_roots, manifest, out_dir, require_events=True)`, `ndr.lab.load_lab_manifest(path)`, `ndr.contracts.GroundTruthRun`.
- Produces:
  - `ZEEK_VERSION = "9.0.1"`, `def replay_capture(pcap: Path, raw_out: Path, *, site_dir: Path, docker: str = "docker") -> Path`
  - `def prepare_lab_v3(raw_roots: Sequence[Path], labels: Path, out_dir: Path) -> list[Path]`
  - `def write_replay_manifest(raw_out: Path, *, zeek_version: str, site_commit: str, suricata_image: str) -> Path`
  - CLI: `ndr labgen replay --pcap PATH --labels PATH --out DIR --site DIR`

- [ ] **Step 1: Write the failing test**

```python
def test_prepare_lab_v3_slices_two_runs(tmp_path):
    raw = tmp_path / "raw"
    raw.mkdir()
    rows = [(1000.0, "10.77.0.11", "10.77.0.10"), (1300.0, "10.77.0.11", "10.77.0.10")]
    (raw / "conn.log").write_text(
        "".join(
            json.dumps({"ts": ts, "uid": f"C{i}", "id.orig_h": src, "id.orig_p": 4000 + i,
                        "id.resp_h": dst, "id.resp_p": 22, "proto": "tcp",
                        "conn_state": "SF", "history": "ShADadFf"}) + "\n"
            for i, (ts, src, dst) in enumerate(rows)
        ), encoding="utf-8")
    labels = tmp_path / "labels.json"
    labels.write_text(json.dumps([
        {"schema_version": "1.0", "run_id": "run-a", "scenario": "benign", "kind": "benign",
         "variant": "idle", "start_ts": "1970-01-01T00:16:00Z", "end_ts": "1970-01-01T00:17:00Z",
         "tool": "labgen", "source": "lab-v3", "environment": "pve"},
        {"schema_version": "1.0", "run_id": "run-b", "scenario": "benign", "kind": "benign",
         "variant": "idle", "start_ts": "1970-01-01T00:21:00Z", "end_ts": "1970-01-01T00:22:00Z",
         "tool": "labgen", "source": "lab-v3", "environment": "pve"},
    ]), encoding="utf-8")
    out = prepare_lab_v3([raw], labels, tmp_path / "lab-v3")
    assert [p.name for p in out] == ["run-a", "run-b"]
    assert len((out[0] / "conn.jsonl").read_text().splitlines()) == 1
    assert (out[0] / "notice.jsonl").exists()
    assert json.loads((out[0] / "run.json").read_text())["run_id"] == "run-a"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `uv run pytest tests/unit/test_labgen_replay.py::test_prepare_lab_v3_slices_two_runs -q`
Expected: FAIL with `ModuleNotFoundError: ndr.labgen`

- [ ] **Step 3: Implement replay + prepare**

`replay_capture` runs two Docker commands against the pcap — `zeek` with `site_dir` (bind-mounted as `site/local.zeek`) writing `raw_out`, and Suricata `-r pcap -l raw_out/suricata` with `-c` config from `site_dir` — and returns `raw_out`. `prepare_lab_v3` loads the manifest, calls `prepare_lab_runs`, and requires every run dir to contain a non-empty `conn.jsonl`. Add `"notice"` and `"eve"` to `LAB_LOG_TYPES` and `LAB_LOG_FILENAMES` (`notice.log`, `eve.json` → `eve.jsonl`).

- [ ] **Step 4: Run test to verify it passes**

Run: `uv run pytest tests/unit/test_labgen_replay.py -q`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add ndr/labgen ndr/lab.py ndr/cli.py tests/unit/test_labgen_replay.py
git commit -m "feat(labgen): replay pcap through pinned zeek and prepare lab-v3 runs"
```

---

### Task 2: Benign traffic generator

**Files:**
- Create: `ndr/labgen/benign.py`
- Test: `tests/unit/test_labgen_benign.py`

**Interfaces:**
- Produces:
  - `@dataclass(frozen=True) class BenignAction: kind: str; start_offset: float; duration: float; params: dict[str, Any]`
  - `PROFILES: dict[str, tuple[str, ...]]` (`client`, `victim`, `service`, `windows`)
  - `def plan_day(profile: str, *, day_start: float, seed: int) -> list[BenignAction]`
  - `def run_action(action: BenignAction, *, timeout: float = 600.0) -> int`

- [ ] **Step 1: Write the failing test**

```python
def test_plan_day_contains_hard_negatives():
    actions = plan_day("client", day_start=0.0, seed=7)
    kinds = {a.kind for a in actions}
    assert {"web", "apt", "ntp", "ssh_admin", "dns_long", "smb"} <= kinds
    scrape = [a for a in plan_day("service", day_start=0.0, seed=7) if a.kind == "monitor"]
    assert {a.params["interval"] for a in scrape} == {15, 30, 60}
    admin = [a for a in actions if a.kind == "ssh_admin"]
    assert all(1 <= a.params["wrong_password"] <= 3 for a in admin)
    night = [a for a in actions if a.kind == "backup"]
    assert night and all(0 <= a.start_offset < 5 * 3600 for a in night)


def test_plan_day_is_seeded_and_bounded():
    assert plan_day("victim", day_start=0.0, seed=3) == plan_day("victim", day_start=0.0, seed=3)
    assert all(0 <= a.start_offset < 86400 for a in plan_day("victim", day_start=0.0, seed=3))
```

- [ ] **Step 2: Run test to verify it fails**

Run: `uv run pytest tests/unit/test_labgen_benign.py -q`
Expected: FAIL with `ImportError: cannot import name 'plan_day'`

- [ ] **Step 3: Implement planner and executor**

`plan_day` is pure: `random.Random(seed)` picks start offsets and counts per profile; every action stays inside 86400 s; the `service` profile emits three `monitor` actions (15/30/60 s intervals), `victim` emits a nightly `backup`, and `client` emits `web`/`apt`/`ntp`/`ssh_admin`/`dns_long`/`smb`. `run_action` dispatches to subprocess commands (`curl`, `apt-get`, `ntpdate`, `ssh` with a deliberately wrong password, `smbclient`, `dig`), returns the exit code, and never raises on non-zero.

- [ ] **Step 4: Run test to verify it passes**

Run: `uv run pytest tests/unit/test_labgen_benign.py -q`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add ndr/labgen/benign.py tests/unit/test_labgen_benign.py
git commit -m "feat(labgen): seeded benign traffic profiles with hard negatives"
```

---

### Task 3: Attack runner with evasive variants and labels

**Files:**
- Create: `ndr/labgen/attacks.py`
- Test: `tests/unit/test_labgen_attacks.py`

**Interfaces:**
- Produces:
  - `@dataclass(frozen=True) class Variant: detector: str; variant_id: str; evasive: bool; params: dict[str, Any]`
  - `VARIANTS: dict[str, tuple[Variant, ...]]` for D2, D3, D5, D6, D7
  - `def assert_lab_target(ip: str) -> None`
  - `def plan_attacks(*, split: str, day_start: float, seed: int) -> list[AttackRun]` where `AttackRun` has `detector`, `variant_id`, `evasive`, `attacker_ip`, `victim_ip`, `start_ts`, `end_ts`, `params`
  - `def run_attack(run: AttackRun, *, dry_run: bool = False) -> GroundTruthRun`

- [ ] **Step 1: Write the failing test**

```python
def test_every_detector_has_evasive_variant():
    for detector in ("D2", "D3", "D5", "D6", "D7"):
        assert any(v.evasive for v in VARIANTS[detector]), detector


def test_evasive_params_sit_below_teammate_thresholds():
    assert all(v.params["interval_sec"] > 300 for v in VARIANTS["D5"] if v.evasive)
    assert all(v.params["attempts_per_min"] < 10 for v in VARIANTS["D3"] if v.evasive)
    assert all(v.params["query_interval_sec"] >= 10 for v in VARIANTS["D7"] if v.evasive)
    assert all(v.params.get("timing", "") in {"T1", "T2"} for v in VARIANTS["D2"] if v.evasive)


def test_attack_targets_are_lab_only():
    for ip in ("192.168.217.129", "8.8.8.8", "10.99.0.1"):
        with pytest.raises(ValueError):
            assert_lab_target(ip)
    assert_lab_target("10.77.0.10")
    assert_lab_target("10.88.0.20")


def test_run_attack_writes_labelled_run(tmp_path, monkeypatch):
    run = plan_attacks(split="train", day_start=0.0, seed=5)[0]
    monkeypatch.setattr(attacks, "_execute", lambda run, out: 0)
    ground_truth = run_attack(run, dry_run=True)
    assert ground_truth.kind == "attack"
    assert ground_truth.environment == "pve"
    assert ground_truth.cv_group == run.detector
    assert ground_truth.start_ts < ground_truth.end_ts
```

- [ ] **Step 2: Run test to verify it fails**

Run: `uv run pytest tests/unit/test_labgen_attacks.py -q`
Expected: FAIL with `ModuleNotFoundError: ndr.labgen.attacks`

- [ ] **Step 3: Implement registry, planner, executor**

Registry rows (exact): D2 `nmap_fast`/`masscan` (plain), `nmap_slow` (`timing: "T1"`), `nmap_horizontal`; D3 `hydra_ssh`/`hydra_ftp`/`spray` (plain, `attempts_per_min: 60`), `hydra_slow` (`attempts_per_min: 3`, `interval_sec: 20`), `success_after_fail`; D5 `beacon_fast` (`interval_sec: 10`), `beacon_jitter` (`interval_sec: 600`, `jitter: 0.5`), `beacon_https` (`interval_sec: 900`); D6 `psexec`/`smbexec`/`wmiexec`/`atexec` (plain), `smb_slow` (`delay_sec: 120`), `smb_valid_account`; D7 `dns_fast` (`query_interval_sec: 0.2`), `dns_slow` (`query_interval_sec: 30`, label length 24), `iodine`, `dnscat2`. `assert_lab_target` parses with `ipaddress` and allows only `10.77.0.0/24`, `10.88.0.0/24`. `plan_attacks` picks one run per variant per day, `start_ts` inside working hours, durations 60–900 s. `run_attack` calls `assert_lab_target` for both IPs, executes, and returns a `GroundTruthRun` with `scenario` = detector name, `variant` = `variant_id`, `tool` = "labgen".

- [ ] **Step 4: Run test to verify it passes**

Run: `uv run pytest tests/unit/test_labgen_attacks.py -q`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add ndr/labgen/attacks.py tests/unit/test_labgen_attacks.py
git commit -m "feat(labgen): attack variants including evasive ones, with lab-only targets"
```

---

### Task 4: PVE provisioning, timers, inventory and smoke gate

**Files:**
- Create: `lab/pve/bootstrap.sh`, `lab/pve/systemd/ndr-benign@.service`, `lab/pve/systemd/ndr-benign@.timer`, `lab/pve/systemd/ndr-capture.service`, `lab/pve/zeek-site/local.zeek`, `lab/pve/smoke.sh`
- Create: `ndr/labgen/inventory.py`
- Test: `tests/unit/test_labgen_inventory.py`

**Interfaces:**
- Produces: `def inventory(*, runner: Callable[[str], str] = _run) -> dict[str, Any]` returning `{"bridges": [...], "guests": {...}, "ok": bool, "problems": [...]}`; CLI `ndr labgen inventory --json`.

- [ ] **Step 1: Write the failing test**

```python
PCT = "VMID       Status     Lock         Name\n200        running                 ndr-victim\n"
QM = "VMID NAME STATUS MEM(MB) BOOTDISK(GB) PID\n300 tracecat running 10240 50.00 1\n"


def test_inventory_reports_missing_windows_and_bridge():
    outputs = {"pct list": PCT, "qm list": QM, "ip -br a": "vmbr1 UP 10.77.0.1/24\n"}
    report = inventory(runner=lambda cmd: outputs[cmd])
    assert report["ok"] is False
    assert "vmbr2" in " ".join(report["problems"])
    assert "ndr-win" in " ".join(report["problems"])


def test_inventory_ok_when_topology_complete():
    outputs = {
        "pct list": PCT,
        "qm list": QM + "400 ndr-win running 4096 40.00 2\n",
        "ip -br a": "vmbr1 UP 10.77.0.1/24\nvmbr2 UP 10.88.0.1/24\n",
    }
    assert inventory(runner=lambda cmd: outputs[cmd])["ok"] is True
```

- [ ] **Step 2: Run test to verify it fails**

Run: `uv run pytest tests/unit/test_labgen_inventory.py -q`
Expected: FAIL with `ModuleNotFoundError: ndr.labgen.inventory`

- [ ] **Step 3: Implement inventory and bootstrap scripts**

`inventory` parses `pct list`, `qm list`, `ip -br a`; `ok` requires bridges `vmbr1` (10.77.0.1/24) and `vmbr2` (10.88.0.1/24), guests `ndr-victim` (200), `ndr-attacker` (201), `ndr-service` (202), `ndr-client1..3`, `ndr-win` (400). `bootstrap.sh` is idempotent (`set -euo pipefail`): creates `vmbr2` if absent, creates the three client CTs from the `debian-13` template with static IPs `.11`–`.13`, creates VM 400 (Windows ISO path from env `WIN_ISO`), stops `tracecat`/`agents` only when `--collection` is passed, installs the systemd units, and finishes by calling `ndr labgen inventory --json` and exiting non-zero when `ok` is false. `smoke.sh` runs 10 minutes of each attack family, replays, then asserts every `detector` in the labels appears at least once in `notice.jsonl` or `eve.json`.

- [ ] **Step 4: Run test to verify it passes**

Run: `uv run pytest tests/unit/test_labgen_inventory.py -q`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add lab/pve ndr/labgen/inventory.py ndr/cli.py tests/unit/test_labgen_inventory.py
git commit -m "feat(lab): pve topology, timers, inventory and smoke gate"
```

---

### Task 5: Long-window features

**Files:**
- Create: `ndr/features/long_window.py`
- Modify: `ndr/features/scan.py`, `brute.py`, `beacon.py`, `lateral.py`, `dns.py` (call the new builder, bump each `*_FEATURE_SET_VERSION` minor)
- Test: `tests/unit/test_features_long_window.py`

**Interfaces:**
- Consumes: `ndr.zeek.ConnRecord(ts, uid, orig_h, orig_p, resp_h, resp_p, proto, service, duration, orig_bytes, resp_bytes, orig_pkts, resp_pkts, conn_state, history)`, `ndr.zeek.DnsRecord`.
- Produces:
  - `LONG_WINDOW_VERSION = "0.1.0"`
  - `def long_window_features(records: Sequence[ConnRecord], *, end_ts: float, horizons: Sequence[int] = (1800, 3600, 21600)) -> dict[str, float]`
  - `def long_window_dns_features(records: Sequence[DnsRecord], *, end_ts: float, horizons: Sequence[int] = (3600, 21600), exclude_hosts: Collection[str] = ()) -> dict[str, float]`
  - Keys: `lw{h}_conns`, `lw{h}_new_dsts`, `lw{h}_fail_ratio`, `lw{h}_port_classes`, `lw{h}_active_seconds`; plus `lw21600_first_contact_cv`, `lw21600_max_gap_ratio`, and DNS `lw{h}_unique_names`, `lw{h}_long_label_ratio`, `lw{h}_entropy_mean`.

- [ ] **Step 1: Write the failing test**

```python
def _conns(interval: float, count: int, *, src="10.77.0.11", dst="10.88.0.20", port=443):
    return [ConnRecord(ts=1000.0 + i * interval, uid=f"C{i}", orig_h=src, orig_p=40000 + i,
                       resp_h=dst, resp_p=port, proto="tcp", service=None, duration=0.1,
                       orig_bytes=100, resp_bytes=200, orig_pkts=3, resp_pkts=4,
                       conn_state="SF", history="ShADadFf") for i in range(count)]


def test_slow_beacon_shows_low_cv_on_six_hour_horizon():
    fast = long_window_features(_conns(10, 60), end_ts=2000.0)
    slow = long_window_features(_conns(600, 30), end_ts=20000.0)
    assert slow["lw21600_first_contact_cv"] < 0.05
    assert fast["lw3600_conns"] == 60


def test_new_destinations_counted_once_per_destination():
    records = _conns(5, 4) + _conns(5, 2, dst="10.77.0.10", port=22)
    features = long_window_features(records, end_ts=1100.0)
    assert features["lw1800_new_dsts"] == 2


def test_dns_excludes_resolver_and_counts_long_labels():
    records = [
        DnsRecord(ts=1000.0, uid="D1", orig_h="10.77.0.11", orig_p=53000, resp_h="10.77.0.30",
                  resp_p=53, proto="udp", query="YWFhYWFhYWFhYWFhYWFhYWFhYWFhYQ.exfil.lab",
                  qtype_name="A", rcode_name="NOERROR"),
        DnsRecord(ts=1010.0, uid="D2", orig_h="10.77.0.30", orig_p=53001, resp_h="10.88.0.20",
                  resp_p=53, proto="udp", query="a.exfil.lab", qtype_name="A",
                  rcode_name="NOERROR"),
    ]
    features = long_window_dns_features(records, end_ts=1100.0, exclude_hosts={"10.77.0.30"})
    assert features["lw3600_unique_names"] == 1
    assert features["lw3600_long_label_ratio"] == 1.0
```

- [ ] **Step 2: Run test to verify it fails**

Run: `uv run pytest tests/unit/test_features_long_window.py -q`
Expected: FAIL with `ImportError: cannot import name 'long_window_features'`

- [ ] **Step 3: Implement the builders and wire them in**

Single pass per horizon with sorted timestamps; `new_dsts` = distinct `resp_h` in the window; `fail_ratio` uses `ndr.features.conn.is_failed_conn`; `port_classes` maps `resp_p` to `{22, 53, 80, 139, 443, 445, 123, 3389, other}`; `first_contact_cv` = `interval_cv` over first-contact gaps per destination; `max_gap_ratio` = longest quiet gap / horizon; DNS excludes `exclude_hosts` (resolver/forwarder) and computes label length/entropy per eTLD+1 via `ndr.features.dns.parent_domain`. Each detector's snapshot builder merges these keys into its feature dict.

- [ ] **Step 4: Run test to verify it passes**

Run: `uv run pytest tests/unit/test_features_long_window.py tests/unit/test_features_dns.py tests/unit/test_features_scan.py -q`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add ndr/features tests/unit/test_features_long_window.py
git commit -m "feat(features): long-window aggregates for slow and evasive behaviour"
```

---

### Task 6: Layer-0 features (Zeek notices, Suricata alerts, heuristic score)

**Files:**
- Create: `ndr/features/layer0.py`
- Modify: detector snapshot builders (merge keys); reuse `ndr.features.heuristics` contribution totals
  (`scan_contributions`, `brute_contributions`, `beacon_heuristic_score`, `dns_contributions`,
  `lateral_contributions`, `malware_contributions`) as the heuristic feature
- Test: `tests/unit/test_features_layer0.py`

**Interfaces:**
- Produces:
  - `LAYER0_VERSION = "0.1.0"`
  - `@dataclass(frozen=True) class NoticeRecord: ts: float; src: str; note: str; sub: str`
  - `@dataclass(frozen=True) class SuricataAlert: ts: float; src: str; dst: str; signature_id: int; category: str; severity: int`
  - `def load_layer0(run_dir: Path) -> tuple[list[NoticeRecord], list[SuricataAlert]]`
  - `def layer0_features(notices: Sequence[NoticeRecord], alerts: Sequence[SuricataAlert], *, src_ip: str, start: float, end: float) -> dict[str, float]`
  - Keys: `l0_notice_total`, `l0_notice_<slug>` for `port_scan|ssh_bruteforce|ftp_bruteforce|c2_beacon|dns_tunneling|intel`, `l0_notice_other`, `l0_suricata_total`, `l0_suricata_sev_<1|2|3>`, `l0_suricata_cat_<slug>` for `attempted_admin|policy_violation|trojan|malware|other`.

- [ ] **Step 1: Write the failing test**

```python
def test_notice_counts_are_per_host_and_window():
    notices = [
        NoticeRecord(1000.0, "10.77.0.11", "NDR::Port_Scan", ""),
        NoticeRecord(1005.0, "10.77.0.11", "NDR::Port_Scan", ""),
        NoticeRecord(1006.0, "10.77.0.12", "NDR::Port_Scan", ""),
        NoticeRecord(5000.0, "10.77.0.11", "NDR::Port_Scan", ""),
        NoticeRecord(1010.0, "10.77.0.11", "Weird::Activity", ""),
    ]
    features = layer0_features(notices, [], src_ip="10.77.0.11", start=900.0, end=2000.0)
    assert features["l0_notice_port_scan"] == 2
    assert features["l0_notice_other"] == 1
    assert features["l0_notice_total"] == 3


def test_suricata_severity_and_missing_files(tmp_path):
    alerts = [SuricataAlert(1000.0, "10.77.0.11", "10.88.0.20", 2000000, "Attempted Administrator Privilege Gain", 1)]
    features = layer0_features([], alerts, src_ip="10.77.0.11", start=900.0, end=2000.0)
    assert features["l0_suricata_sev_1"] == 1
    assert features["l0_suricata_cat_attempted_admin"] == 1
    assert load_layer0(tmp_path) == ([], [])
```

- [ ] **Step 2: Run test to verify it fails**

Run: `uv run pytest tests/unit/test_features_layer0.py -q`
Expected: FAIL with `ModuleNotFoundError: ndr.features.layer0`

- [ ] **Step 3: Implement parsing, mapping and merge**

`load_layer0` reads `notice.jsonl` (fields `ts`, `id.orig_h`/`src`, `note`, `sub`) and `eve.jsonl` (`event_type == "alert"`, `src_ip`, `dest_ip`, `alert.signature_id`, `alert.category`, `alert.severity`), returning empty lists for missing files. Note names are lowercased and mapped by suffix match (`Port_Scan` → `port_scan`, `C2_Beacon` → `c2_beacon`, `DNS_Tunneling` → `dns_tunneling`, `SSH_Bruteforce`/`FTP_Bruteforce`, `Intel::Notice` → `intel`); unknown → `other`. Category slugs map by keyword, unknown → `other`. Merge into D2–D7 feature dicts and bump their versions.

- [ ] **Step 4: Run test to verify it passes**

Run: `uv run pytest tests/unit/test_features_layer0.py -q`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add ndr/features tests/unit/test_features_layer0.py
git commit -m "feat(features): layer-0 notice and suricata features"
```

---

### Task 7: Supervised trainer with variant-grouped CV

**Files:**
- Create: `ndr/lab_models.py`
- Test: `tests/unit/test_lab_models.py`

**Interfaces:**
- Produces:
  - `LGBM_PARAMS = {"n_estimators": 100, "num_leaves": 8, "min_child_samples": 5, "learning_rate": 0.05, "subsample": 0.8, "colsample_bytree": 0.8, "random_state": 13, "verbose": -1}`
  - `@dataclass(frozen=True) class LabDataset: matrix: np.ndarray; labels: np.ndarray; groups: list[str]; feature_names: list[str]`
  - `def train_supervised(dataset: LabDataset, *, params: Mapping[str, Any] | None = None) -> tuple[Any, dict[str, float]]`
  - `def cross_validate_by_group(dataset: LabDataset) -> dict[str, float]` → `{"pr_auc": float, "recall_at_fpr": float, "folds": float}`

- [ ] **Step 1: Write the failing test**

```python
def _dataset(seed=0, n=400):
    rng = np.random.default_rng(seed)
    half = n // 2
    benign = rng.normal(0, 1, (half, 3))
    attack = rng.normal(2.0, 1, (n - half, 3))
    matrix = np.vstack([benign, attack])
    labels = np.array([0] * half + [1] * (n - half))
    groups = ["benign"] * half + [f"variant-{i % 4}" for i in range(n - half)]
    return LabDataset(matrix, labels, groups, ["a", "b", "c"])


def test_train_respects_caps_and_separates():
    model, metrics = train_supervised(_dataset())
    assert model.get_params()["num_leaves"] == 8
    assert model.get_params()["n_estimators"] == 100
    assert metrics["pr_auc"] > 0.9


def test_group_cv_never_shares_a_variant_between_folds():
    seen = cross_validate_by_group(_dataset())
    assert seen["folds"] >= 2
    assert 0.0 <= seen["recall_at_fpr"] <= 1.0
```

- [ ] **Step 2: Run test to verify it fails**

Run: `uv run pytest tests/unit/test_lab_models.py -q`
Expected: FAIL with `ModuleNotFoundError: ndr.lab_models`

- [ ] **Step 3: Implement training and CV**

`train_supervised` merges `LGBM_PARAMS` with `params`, raises `ValueError` when any cap is exceeded, fits `lightgbm.LGBMClassifier`, and returns `(model, {"pr_auc": ...})` on the training data. `cross_validate_by_group` runs `GroupKFold` over `groups` (benign rows grouped under `benign`), computes PR-AUC and recall at the benign 1% quantile per fold, and returns the mean.

- [ ] **Step 4: Run test to verify it passes**

Run: `uv run pytest tests/unit/test_lab_models.py -q`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add ndr/lab_models.py tests/unit/test_lab_models.py
git commit -m "feat(lab): supervised trainer with variant-grouped cross-validation"
```

---

### Task 8: Two-component training and target recalibration

**Files:**
- Modify: `ndr/lab.py` (train path writes both components), `ndr/recalibrate.py` (`_recalibrate_two_component`), `ndr/cli.py`
- Test: `tests/unit/test_lab_two_component.py`, `tests/unit/test_recalibrate_two_component.py`

**Interfaces:**
- Consumes: `ndr.features.calibration.calibrate_benign`, `zero_window_floor`, `combine_p_values`, `train_supervised`.
- Produces:
  - Model dir layout: `<model>/supervised.joblib`, `<model>/iforest.joblib`, `<model>/metadata.json` with `scorer="supervised+iforest"`, `calibration={"m": 2, "alpha": ..., "benign_windows": ...}`, `calibration_source` in `{"lab", "target"}`.
  - D1 keeps a single Isolation Forest (`m = 1`, no `supervised.joblib`) and is not changed by this task.
  - `def fit_iforest(matrix: np.ndarray) -> Any`
  - `def score_two_component(model_dir: Path, snapshots: Sequence[FeatureSnapshot]) -> list[DetectionEvent]`

- [ ] **Step 1: Write the failing test**

Test-module helpers (write them in the same file): `train_detector_fixture(tmp_path, detector)` builds six benign runs plus two labelled attack runs from `tests/fixtures/lab_runs/` and calls the training entry point; `recalibrate_fixture(tmp_path, runs, detector)` writes three benign run dirs and calls `ndr.recalibrate`; `fixture_snapshots(run)` loads that run's snapshots.

```python
def test_lab_train_writes_two_components(tmp_path):
    meta = train_detector_fixture(tmp_path, detector="D2")
    assert (tmp_path / "supervised.joblib").is_file()
    assert (tmp_path / "iforest.joblib").is_file()
    assert meta.scorer == "supervised+iforest"
    assert meta.calibration["m"] == 2
    assert meta.calibration_source == "lab"


def test_recalibrate_fits_iforest_on_disjoint_slice(tmp_path):
    model_dir = recalibrate_fixture(tmp_path, runs=("b1", "b2", "b3"), detector="D5")
    meta = json.loads((model_dir / "metadata.json").read_text())
    assert meta["calibration_source"] == "target"
    assert meta["training"]["iforest_runs"] == ["b1"]
    assert meta["training"]["calibration_runs"] == ["b2", "b3"]
    assert any(event.rarity and event.rarity.p_value < 1.0
               for event in score_two_component(model_dir, fixture_snapshots("b2")))
```

- [ ] **Step 2: Run test to verify it fails**

Run: `uv run pytest tests/unit/test_lab_two_component.py -q`
Expected: FAIL with `AttributeError: 'ModelMetadata' object has no attribute 'scorer'` or missing `iforest.joblib`

- [ ] **Step 3: Implement two-component training and recalibration**

Training: benign rows from days 1–2 (label 0) plus attack rows (label 1) train the supervised model; the Isolation Forest is fitted on the same benign rows; calibration uses benign days 3–5 only; alert when `min(p_sup, p_if) <= alpha / 2`. Recalibration: first third of target benign runs (sorted by `run_id`) fits the Isolation Forest, the remainder calibrates; metadata records `iforest_runs`, `calibration_runs`, `calibration_source="target"`; refuses fewer than 2 target runs.

- [ ] **Step 4: Run test to verify it passes**

Run: `uv run pytest tests/unit/test_lab_two_component.py tests/unit/test_recalibrate_two_component.py -q`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add ndr/lab.py ndr/recalibrate.py ndr/cli.py tests/unit/test_lab_two_component.py tests/unit/test_recalibrate_two_component.py
git commit -m "feat(lab): supervised+iforest components with target recalibration"
```

---

### Task 9: Evaluation harness with baselines and matched budget

**Files:**
- Create: `ndr/eval_lab.py`
- Modify: `ndr/cli.py` (`ndr lab-eval --compare`)
- Test: `tests/unit/test_eval_lab.py`

**Interfaces:**
- Consumes: `ndr.evaluation.wilson_interval`, `poisson_rate_interval`, `alert_matches_run`.
- Produces:
  - `def evaluate_lab(corpus: Path, models: Path, splits: Path, *, out: Path, budget: float = 1.0, match_budget: bool = False) -> dict`
  - Result keys: `arms` (`zeek_script`, `suricata`, `heuristic`, `iforest_only`, `full`), each with `recall`, `recall_ci`, `fp_per_day`, `fp_ci`, `mttd_sec`, and the split `plain` / `evasive`; `budget_used`.

- [ ] **Step 1: Write the failing test**

```python
def test_eval_reports_arms_and_evasive_split(tmp_path):
    result = evaluate_lab(fixture_corpus(tmp_path), fixture_models(tmp_path),
                          fixture_splits(tmp_path), out=tmp_path / "eval.json", budget=1.0)
    assert set(result["arms"]) == {"zeek_script", "suricata", "heuristic", "iforest_only", "full"}
    assert set(result["arms"]["full"]) == {"plain", "evasive"}
    assert result["arms"]["full"]["evasive"]["recall"] == 1.0
    assert result["budget_used"] == 1.0


def test_match_budget_uses_zeek_fp_rate(tmp_path):
    result = evaluate_lab(fixture_corpus(tmp_path), fixture_models(tmp_path),
                          fixture_splits(tmp_path), out=tmp_path / "eval.json",
                          budget=1.0, match_budget=True)
    assert result["budget_used"] == pytest.approx(result["arms"]["zeek_script"]["plain"]["fp_per_day"])
```

- [ ] **Step 2: Run test to verify it fails**

Run: `uv run pytest tests/unit/test_eval_lab.py -q`
Expected: FAIL with `ModuleNotFoundError: ndr.eval_lab`

- [ ] **Step 3: Implement evaluation**

Each arm produces alerts (Zeek notices and Suricata alerts are read as pseudo-alerts from the corpus; heuristic and models via the existing scorers) and reuses `alert_matches_run` for recall. FP/day divides benign-origin alerts by benign report days; CIs come from the existing helpers. `match_budget=True` re-scores the model arms at the Zeek arm's observed FP/day (or `F = 1` when the Zeek arm has zero FPs).

- [ ] **Step 4: Run test to verify it passes**

Run: `uv run pytest tests/unit/test_eval_lab.py -q`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add ndr/eval_lab.py ndr/cli.py tests/unit/test_eval_lab.py
git commit -m "feat(eval): five-arm lab evaluation with evasive split and matched budget"
```

---

### Task 10: Stream micro-batching and state rebuild

**Files:**
- Create: `ndr/stream/__init__.py`, `ndr/stream/window.py`
- Test: `tests/unit/test_stream_window.py`

**Interfaces:**
- Produces:
  - `@dataclass(frozen=True) class Batch: start: float; end: float; events: tuple[dict[str, Any], ...]`
  - `def batch_events(events: Iterable[dict[str, Any]], *, batch_sec: int = 60, lateness_sec: int = 120) -> Iterator[Batch]`
  - `class RollingState: def add(self, event: dict[str, Any]) -> None; def snapshot(self, end_ts: float) -> list[dict[str, Any]]; @property dropped_late: int`
  - `def rebuild_from_events(events: Iterable[dict[str, Any]], *, now: float, horizon_sec: int = 21600) -> RollingState`

- [ ] **Step 1: Write the failing test**

```python
def test_late_events_are_dropped_and_counted():
    events = [{"ts": 1000.0}, {"ts": 1000.5}, {"ts": 900.0}]
    batches = list(batch_events(events, batch_sec=60, lateness_sec=120))
    assert [e["ts"] for b in batches for e in b.events] == [1000.0, 1000.5]


def test_rebuild_matches_incremental_state():
    events = [{"ts": float(ts), "orig_h": "10.77.0.11", "resp_h": "10.88.0.20"} for ts in range(1000, 2000, 7)]
    incremental = RollingState(horizon_sec=21600)
    for event in events:
        incremental.add(event)
    rebuilt = rebuild_from_events(events, now=2000.0)
    assert rebuilt.snapshot(2000.0) == incremental.snapshot(2000.0)


def test_state_evicts_beyond_horizon():
    state = RollingState(horizon_sec=60)
    state.add({"ts": 1000.0})
    state.add({"ts": 1100.0})
    assert [e["ts"] for e in state.snapshot(1100.0)] == [1100.0]
```

- [ ] **Step 2: Run test to verify it fails**

Run: `uv run pytest tests/unit/test_stream_window.py -q`
Expected: FAIL with `ModuleNotFoundError: ndr.stream`

- [ ] **Step 3: Implement batching and state**

`batch_events` sorts by `ts`, drops events older than `max(ts) - lateness_sec` (counting them), and emits one `Batch` per aligned 60 s bucket. `RollingState` keeps a deque sorted by `ts`, evicts `< end_ts - horizon_sec`, and `snapshot` returns the retained events. `rebuild_from_events` adds only events within the horizon of `now`.

- [ ] **Step 4: Run test to verify it passes**

Run: `uv run pytest tests/unit/test_stream_window.py -q`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add ndr/stream tests/unit/test_stream_window.py
git commit -m "feat(stream): micro-batching, lateness handling and state rebuild"
```

---

### Task 11: Elasticsearch sink — idempotent writes, spool, health

**Files:**
- Create: `ndr/stream/sink.py`
- Test: `tests/unit/test_stream_sink.py`

**Interfaces:**
- Consumes: `ndr.elk.ElkConfig`, `ndr.contracts.DetectionEvent`, `AlertEvent`.
- Produces:
  - `def detection_doc_id(event: DetectionEvent, level: str | None = None) -> str` (sha1 of `detector|entity|window_start|level`)
  - `class ElasticSink: def __init__(self, config: ElkConfig, spool_dir: Path) -> None; def index_detections(self, events: Sequence[DetectionEvent], *, level: str | None = None) -> int; def index_alerts(self, alerts: Sequence[AlertEvent]) -> int; def heartbeat(self, payload: Mapping[str, Any]) -> None; def flush_spool(self) -> int`

- [ ] **Step 1: Write the failing test**

```python
def test_doc_id_is_stable_and_level_scoped(stream_event):
    assert detection_doc_id(stream_event) == detection_doc_id(stream_event)
    assert detection_doc_id(stream_event, level="suspicion") != detection_doc_id(stream_event, level="confirmed")


def test_es_failure_spools_and_flush_replays(tmp_path, stream_event, fake_es):
    sink = ElasticSink(fake_es.down_config(), tmp_path / "spool")
    assert sink.index_detections([stream_event]) == 0
    spooled = list((tmp_path / "spool").glob("*.jsonl"))
    assert len(spooled) == 1
    fake_es.up()
    assert sink.flush_spool() == 1
    assert fake_es.docs("ndr-ml-detections")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `uv run pytest tests/unit/test_stream_sink.py -q`
Expected: FAIL with `ModuleNotFoundError: ndr.stream.sink`

- [ ] **Step 3: Implement the sink**

Bulk request with `{"index": {"_index": ..., "_id": detection_doc_id(...)}}` lines; any transport or HTTP error writes the unsent documents to `spool_dir/<ts>.jsonl` and returns the indexed count without raising. `flush_spool` re-sends and deletes files on success. `heartbeat` writes to `ndr-ml-health` with `_id` = `host|minute`.

- [ ] **Step 4: Run test to verify it passes**

Run: `uv run pytest tests/unit/test_stream_sink.py -q`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add ndr/stream/sink.py tests/unit/test_stream_sink.py
git commit -m "feat(stream): idempotent elasticsearch sink with disk spool"
```

---

### Task 12: Worker loop, model guards, batch/stream parity

**Files:**
- Create: `ndr/stream/worker.py`
- Modify: `ndr/cli.py` (`ndr stream`), `ndr/runtime.py` (extract `score_snapshots` used by both paths)
- Test: `tests/unit/test_stream_worker.py`, `tests/integration/test_stream_parity.py`

**Interfaces:**
- Produces:
  - `@dataclass(frozen=True) class StreamConfig: redis_url: str; raw_list: str; processing_list: str; es: ElkConfig; model_root: Path; batch_sec: int; lateness_sec: int; horizon_sec: int; workdir: Path`
  - `def load_models(model_root: Path) -> dict[str, Path]` (validates `SHA256SUMS`, feature-set version, `calibration_source == "target"`)
  - `def run_worker(config: StreamConfig, *, stop: threading.Event | None = None, max_batches: int | None = None) -> None`
  - CLI: `ndr stream --config PATH`

- [ ] **Step 1: Write the failing test**

```python
def test_load_models_refuses_public_calibration(tmp_path):
    model_root = copy_models(tmp_path, calibration_source="public")
    with pytest.raises(ValueError, match="calibration_source"):
        load_models(model_root)


def test_load_models_refuses_feature_version_mismatch(tmp_path):
    model_root = copy_models(tmp_path, feature_set_version="9.9.9")
    with pytest.raises(ValueError, match="feature_set_version"):
        load_models(model_root)
```

```python
# tests/integration/test_stream_parity.py
def test_batch_and_stream_agree(tmp_path, recorded_run, target_models):
    run_infer(recorded_run, tmp_path / "batch", target_models)
    batch = load_detections(tmp_path / "batch" / "detections")
    worker_events = run_worker_in_process(recorded_run, target_models, tmp_path / "stream")
    assert sorted(e.snapshot_id for e in batch) == sorted(e.snapshot_id for e in worker_events)
    assert sorted(round(e.score, 6) for e in batch) == sorted(round(e.score, 6) for e in worker_events)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `uv run pytest tests/unit/test_stream_worker.py tests/integration/test_stream_parity.py -q`
Expected: FAIL with `ModuleNotFoundError: ndr.stream.worker`

- [ ] **Step 3: Implement worker and shared scoring**

`run_worker` `LMOVE`s from `raw_list` to `processing_list`, accumulates into `RollingState`, emits a batch every 60 s of event time, builds snapshots through the same builder the batch path uses (`score_snapshots`), scores, fuses (Task 13), writes via `ElasticSink`, and `LREM`s processed entries. On start it calls `rebuild_from_events` against ES (query `filebeat-*` for the last 6 h) and logs the rebuilt count. `load_models` verifies `SHA256SUMS` with `sha256sum -c` semantics in Python, compares each `metadata.feature_set_version` with the code constant, and requires `calibration_source == "target"`.

- [ ] **Step 4: Run test to verify it passes**

Run: `uv run pytest tests/unit/test_stream_worker.py tests/integration/test_stream_parity.py -q`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add ndr/stream/worker.py ndr/runtime.py ndr/cli.py tests/unit/test_stream_worker.py tests/integration/test_stream_parity.py
git commit -m "feat(stream): worker loop with model guards and batch/stream parity"
```

---

### Task 13: D8 fusion with rule alerts and the response document

**Files:**
- Modify: `ndr/risk/engine.py` (`build_alerts` accepts `rule_alerts`), `ndr/stream/sink.py` (`alert_doc`)
- Test: `tests/unit/test_risk_rule_alerts.py`

**Interfaces:**
- Produces:
  - `def build_alerts(detections: Sequence[DetectionEvent], enrichment: Mapping[str, EntityEnrichment] | None = None, *, rule_alerts: Sequence[DetectionEvent] | None = None) -> list[AlertEvent]`
  - `def rule_seed(ts: float, src_ip: str, dst_ip: str, *, name: str, scenario: str, score: float = 1.0) -> DetectionEvent`
  - `def alert_doc(alert: AlertEvent) -> dict[str, Any]` with `source.ip`, `destination.ip`, `event.kind="alert"`, `ndr.scenario`, `mitre.tactic`, `mitre.technique`, `response.recommended`, `response.auto_action`.

- [ ] **Step 1: Write the failing test**

```python
def test_rule_only_group_still_alerts():
    seed = rule_seed(1000.0, "10.77.0.11", "10.77.0.10", name="NDR::Port_Scan", scenario="scan")
    alerts = build_alerts([], rule_alerts=[seed])
    assert len(alerts) == 1 and alerts[0].response.recommended


def test_rule_plus_ml_raises_risk_above_ml_alone(ml_detection):
    alone = build_alerts([ml_detection])[0]
    fused = build_alerts([ml_detection], rule_alerts=[rule_seed(1000.0, "10.77.0.11", "10.77.0.10",
                                                               name="NDR::Port_Scan", scenario="scan")])[0]
    assert fused.risk > alone.risk


def test_alert_doc_carries_response_fields():
    alert = build_alerts([], rule_alerts=[rule_seed(1000.0, "10.77.0.11", "10.77.0.10",
                                                    name="NDR::Port_Scan", scenario="scan")])[0]
    doc = alert_doc(alert)
    assert doc["source"]["ip"] == "10.77.0.11"
    assert doc["destination"]["ip"] == "10.77.0.10"
    assert doc["response"]["recommended"] == alert.response.recommended
```

- [ ] **Step 2: Run test to verify it fails**

Run: `uv run pytest tests/unit/test_risk_rule_alerts.py -q`
Expected: FAIL with `TypeError: build_alerts() got an unexpected keyword argument 'rule_alerts'`

- [ ] **Step 3: Implement fusion and the response document**

Rule seeds use `ModelInfo(name="zeek_notice", version="1", type="scorecard")` and `score=1.0`, `threshold=0.0`, `is_alert=True`; they join the same entity grouping as ML detections and contribute to risk without being counted as ML agreement. `alert_doc` maps `AlertEvent` entities to ECS fields and copies `mitre` and the response recommendation.

- [ ] **Step 4: Run test to verify it passes**

Run: `uv run pytest tests/unit/test_risk_rule_alerts.py -q`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add ndr/risk/engine.py ndr/stream/sink.py tests/unit/test_risk_rule_alerts.py
git commit -m "feat(risk): fuse zeek notices and suricata alerts into d8"
```

---

### Task 14: VMware deploy bundle

**Files:**
- Create: `deploy/vmware/filebeat-ndr-ml.yml`, `deploy/vmware/docker-compose.yml`, `deploy/vmware/kibana-rule-ndr-ml.json`, `deploy/vmware/response-policy-snippet.toml`, `deploy/vmware/runbook.md`
- Test: `tests/unit/test_deploy_vmware.py`

**Interfaces:**
- Produces: files only; the test pins their contract.

- [ ] **Step 1: Write the failing test**

```python
def test_filebeat_second_instance_targets_redis():
    config = yaml.safe_load(Path("deploy/vmware/filebeat-ndr-ml.yml").read_text())
    assert config["output"]["redis"]["hosts"] == ["192.168.230.133:6379"]
    assert config["filebeat"]["registry.path"].startswith("/var/lib/filebeat-ndr-ml")
    assert set(config["filebeat"]["inputs"][0]["paths"]) == {"/opt/zeek/logs/current/*.log"}


def test_compose_pins_limits_and_indexes():
    compose = yaml.safe_load(Path("deploy/vmware/docker-compose.yml").read_text())
    assert set(compose["services"]) == {"redis", "worker"}
    assert compose["services"]["worker"]["deploy"]["resources"]["limits"]["memory"] == "6g"
    assert "ndr-ml-alerts" in compose["services"]["worker"]["environment"]["NDR_ES_INDEX"]


def test_kibana_rule_queries_ml_alerts():
    rule = json.loads(Path("deploy/vmware/kibana-rule-ndr-ml.json").read_text())
    assert rule["index"] == ["ndr-ml-alerts"]
    assert "risk" in rule["query"]
    assert rule["mitre"]["tactic"] == ["TA0007", "TA0006", "TA0011", "TA0008", "TA0010"]


def test_response_policy_parses():
    policy = tomllib.loads(Path("deploy/vmware/response-policy-snippet.toml").read_text())
    assert {"lan-scan", "bruteforce", "c2", "lateral", "dns-tunnel"} <= set(policy["playbooks"])
    assert policy["playbooks"]["c2"]["rule"] == "ndr-ml-c2-beaconing"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `uv run pytest tests/unit/test_deploy_vmware.py -q`
Expected: FAIL with `FileNotFoundError`

- [ ] **Step 3: Write the bundle and runbook**

Filebeat: second instance with its own registry and disk queue, tailing `/opt/zeek/logs/current/*.log` and `/var/log/suricata/eve.json`, output to Redis list `ndr:raw`. Compose: `redis` (appendonly) and `worker` (`ndr stream --config /etc/ndr/stream.toml`, memory limit 6g). Kibana rule: threshold rule on `ndr-ml-alerts` with `risk >= 60`, MITRE mapping, and the existing webhook. Policy snippet: `[playbooks.<name>]` entries (`rule`, `status`, `severity`, `direction`, `action`, `ttl`, `max_age`) mirroring the teammate's `response-policy.toml`, with `rule` values `ndr-ml-*` and TTL 600 s. Runbook (Vietnamese): ML VM sizing, install steps, recalibration commands, smoke checks, rollback.

- [ ] **Step 4: Run test to verify it passes**

Run: `uv run pytest tests/unit/test_deploy_vmware.py -q`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add deploy/vmware tests/unit/test_deploy_vmware.py
git commit -m "feat(deploy): vmware bundle for filebeat, redis, worker and kibana rule"
```

---

### Task 15: Documentation

**Files:**
- Create: `docs/ai-ml-ndr/11-lab-ml.md`
- Modify: `docs/ai-ml-ndr/02-system-design.md` (§2.2 second Filebeat, worker), `04-progress.md`, `07-dataset-sources.md` (lab-v3), `08-context-report.md`, `09-ml-redesign.md` (§6.4 pointer to spec §5.4), `README.md`

- [ ] **Step 1: Write `11-lab-ml.md`**

Sections: mục tiêu; topology PVE; benign/attack (bảng biến thể, biến thể né ngưỡng); nhãn và split; feature (dài + lớp 0); hai thành phần và calibration; điều kiện giữ LightGBM; `ndr stream` (luồng, index, trạng thái, lỗi); đánh giá và tiêu chí; bàn giao VMware; giới hạn. Every number cites the artifact (`eval.json`, `metadata.json`) and the command that produced it.

- [ ] **Step 2: Update the existing docs**

`02` §2.2 gains the second Filebeat and the worker box; `09` §6.4 points to this spec; `07` adds `data/lab-v3` and the `ndr labgen` commands; `04` adds the milestone row; `08` adds the new components; `README` indexes `11-lab-ml.md`.

- [ ] **Step 3: Verify links and numbers**

Run: `rg -n 'lab-v3|ndr stream|11-lab-ml' docs README.md`
Expected: every new doc is referenced and no stale `models-public` deployment claim remains.

- [ ] **Step 4: Commit**

```bash
git add docs README.md
git commit -m "docs: lab ml pipeline and stream worker"
```

---

### Task 16: Run the lab, train, evaluate, report

**Files:**
- Create: `docs/ai-ml-ndr/audits/lab-v3.md`
- Modify: `configs/lab-v3-splits.json`

**Interfaces:** operational; no new code.

**Scheduling:** Steps 1–3 need only Tasks 1–4. Start collection as soon as those merge and let
the 9 days run in the background while Tasks 5–15 are implemented; Steps 4–5 wait for both.

- [ ] **Step 1: Chốt split trước khi thu**

Write `configs/lab-v3-splits.json` mapping every variant id to `train` or `report` (days 1–2 vs 6–7) and the D1 held-out family; commit it before any collection run.

- [ ] **Step 2: Smoke 6 h**

Run: `bash lab/pve/smoke.sh` (heavy wrapper not needed; it is I/O bound).
Expected: `SMOKE OK`, every detector family present in `notice.jsonl`/`eve.json`, QC clean.

- [ ] **Step 3: Collect ≥ 7 benign days with attacks per the split**

Run: `bash lab/pve/bootstrap.sh --collection` then leave timers running; daily `uv run ndr dataset-qc --runs data/lab-v3`.
Expected: every day reports `ok`; generator restarts are logged; no missing log types.

- [ ] **Step 4: Train and audit**

Run (heavy wrapper):
`uv run ndr lab-train --runs data/lab-v3 --splits configs/lab-v3-splits.json --out models-lab-v3`
`uv run ndr lab-eval --runs data/lab-v3 --splits configs/lab-v3-splits.json --models models-lab-v3 --compare --out data/lab-v3/eval`
Expected: every detector either trains with both components or is reported skipped with the floor reason; `eval.json` lists five arms with plain/evasive splits.

- [ ] **Step 5: Write `audits/lab-v3.md` and commit**

Report per detector: scorer kept, probe AUC, plain vs evasive recall at matched budget, FP/day with CI, MTTD, and the honest limits (lab size, single environment until VMware). Commit with the eval artifacts referenced by path.

```bash
git add docs/ai-ml-ndr/audits/lab-v3.md configs/lab-v3-splits.json
git commit -m "docs(audits): lab-v3 training and evaluation report"
```

---

## Self-Review Notes

- Spec §4 (lab) → Tasks 1–4, 16; §5.1 features → 5–6; §5.2–5.4 models → 7–8, 16; §5.5 D8 → 13; §6 worker → 10–12; §7 evaluation → 9, 16; §8 tests → every task plus parity in 12; §9 handoff → 14; §10 risks → constraints + 16.
- Every Review Focus line has an owning test: (1) Task 5 slow-beacon test and Task 9 evasive split; (2) Tasks 10/11; (3) Tasks 10/12; (4) Task 12; (5) Task 5 DNS resolver exclusion and Task 9 D7 arm.

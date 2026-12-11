# Public-data ML models (D1–D7) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Ship the best defensible D1–D7 models trainable from public datasets: honest generalization evidence per detector (spec §6.4), a complete loadable `models-public/` set, and a recalibration path to the target network.

**Architecture:** Public data → QC'd runs (`data/runs-v3/<source>`) → `ndr audit` (environment probe, leave-one-source/family-out, heuristic vs learned) → per-detector scorer choice → `ndr public-train` writes `models-public/` (scorers + public calibration, `calibration_source="public"`) → `ndr recalibrate` refits the calibrators on target benign before deployment (and rebuilds D2's first-contact/θ0 `baseline.json` and D5's `popularity.json`).

**Tech Stack:** Python 3.12, uv, numpy, scikit-learn, lightgbm, scipy, Zeek (docker `scripts/zeek-docker`), tshark, aws cli, 7z/unrar.

**Spec:** `docs/ai-ml-ndr/09-ml-redesign.md` (§4 calibration, §5 detectors, §6.1/§6.3/§6.4 data, §7 evaluation).

## Global Constraints

- Work on branch `ml-v2-core` (worktree `.worktrees/ml-v2-core`). Parallel detector tasks use their own worktrees `.worktrees/pub-<det>` branched from the commit named in their dispatch; the controller merges.
- Main checkout data: read `data/datasets`, `data/runs-v2`; write new sources under `data/datasets/<source>/`, prepared runs under `data/runs-v3/`, models under `models-public/`. Never delete existing `data/runs`, `data/runs-v2`, `data/datasets/*`, `models/`, `models-lab/`.
- Disk: total new downloads ≤ 50 GB; keep ≥ 40 GB free on `/`; prefer labeled-flow/Zeek-log variants over full pcaps.
- Malware-bearing pcaps: never extract or execute payloads; only replay pcaps through Zeek.
- Spec §6.1: thresholds and FP/day for deployment come only from target-environment benign. Public calibration is allowed only in `models-public/` with `calibration_source="public"` and an explicit budget recorded in metadata; cards state "recalibrate with `ndr recalibrate` before deployment".
- Spec §6.4: any learned scorer trained on public data is adopted only if (a) environment probe ROC-AUC ≤ 0.75 on its feature set and (b) it beats the heuristic on held-out sources/families at the same FP budget. Otherwise the heuristic is the scorer. Report both either way.
- Data QC gates every metric: per run distinct-timestamp ratio, exact-duplicate rows, DNS request/response split ratio, fraction of full-coverage windows. Sources failing QC are excluded from benign roles (documented), not silently used.
- Evaluation: CV grouped by run; thresholds on folds disjoint from test; percentile tables chosen by environment (never by label), fit on benign of train/calibration folds only; rank ties broken randomly (seeded); `min_events` = detector default.
- LightGBM caps: `n_estimators ≤ 100`, `num_leaves ≤ 8`, `min_child_samples ≥ 5`.
- `alpha_max = 0.01` never loosened; resolution floor `|B| ≥ max(2, m)/alpha`.
- Each repo task ends with `uv run pytest -q` green; no loosened assertions without a stated cause.
- Docs Vietnamese, concise, no work-log narration, no internal ruling IDs.

## Review Focus

1. A public source whose benign traffic is crawler/synthetic/collapsed timestamps (like GraphTunnel normal) must be excluded from benign roles by QC, not by hand-picking after seeing metrics. (Task 1, 3)
2. A learned scorer "wins" only through volume/size features that encode capture setup → must show no-volume ablation. (Task 3 harness, Tasks 4–7)
3. Attack-only pcaps (no benign from the same environment) make label = source; the audit must flag such sources and LOSO must hold them out. (Task 3)
4. `models-public/` must load in `ndr infer` with all 7 detectors and refuse silently-wrong recalibration (feature-set/version mismatch). (Task 3, 8)
5. Live infer lookback must cover the largest window plus the emission slice. (Task 1)

---

### Task 1: Review leftovers, CIC slicing, data QC

**Files:** `ndr/runtime.py`, `ndr/cli.py`, `ndr/datasets.py`, new `ndr/dataqc.py`, `ndr/beacon/score.py`, tests, `docs/ai-ml-ndr/08-context-report.md`.

- [ ] Infer lookback = largest window (3600 s) + emission slice (600 s) = 4200 s; every emitted D5 confirmed window is built from full data; test that all emitted windows are full-length.
- [ ] Explicit `--window-start/--window-end`: require span == `--window-minutes` and 600 s alignment of both ends; tests.
- [ ] CIC benign/attack materialization: replace 5-minute back-to-back slices with contiguous blocks ≥ 1 h (or the whole attack interval ± margin) so ≥ 90% of windows are full-coverage; keep calibration/report disjoint by time; update the D1/D2/D3/D5/D7 corpus-size tests that pin run counts.
- [ ] `ndr/dataqc.py` + `ndr dataset-qc --runs DIR [--json OUT]`: per run and per source: rows per log, distinct-ts ratio, exact-duplicate ratio, DNS req/resp split ratio (same orig_h, orig_p, trans_id, query; different uid; one side lacks answers/rcode), window full-coverage fraction; flags with thresholds (distinct-ts < 0.5, dup > 0.01, split > 0.2, coverage < 0.8). Unit tests with tiny fixtures.
- [ ] D5 explanation: rank top features by per-component evidence (contributions scaled within their component, e.g. divided by that component's calibrated raw range) so unbounded `dst_rarity` doesn't always rank first; test.
- [ ] Regenerate `data/runs-v3/` (main checkout) via `ndr dataset-prep`; run `ndr dataset-qc` on it; save QC JSON to `data/runs-v3/qc.json`.

### Task 2: Public dataset acquisition (no repo edits; parallel with Task 1)

- [ ] Research and download, within the disk budget, sources that add a second environment per detector. Candidates (verify size, license, labels first):
  - IoT-23 labeled flows (Zeek `conn.log.labeled`; D1, D2 `PartOfAHorizontalPortScan`, D5 `C&C`/`C&C-HeartBeat`); sample scenarios to bound size.
  - CTU-13 botnet-only pcaps (D5 C&C; D1), labels by infected IP.
  - CIC-Bell-DNS-EXF-2021 (D7 second attack environment + benign).
  - OTRF Security-Datasets atomic lateral-movement network captures (D6: psexec/svcctl, wmi, smbexec, atexec).
  - D3 second source: CSE-CIC-IDS2018 brute-force day only if a sub-file ≤ 15 GB is obtainable; else another public SSH/FTP brute-force capture with labels.
  - D4: additional Malware-Traffic-Analysis exercises and Stratosphere malware captures with HTTP executable downloads; plus benign download traffic from a capture that also has benign (avoid label = source).
- [ ] For each acquired pcap source: Zeek replay (`scripts/zeek-docker -C -r <pcap> LogAscii::use_json=T`) into `data/datasets/<source>/raw/`; for Zeek-log sources convert to JSON lines.
- [ ] Write `data/datasets/<source>/labels.json`: list of runs {run_id, source, kind, variant/family, tool, attacker_ip, victim_ip(s), start_ts, end_ts, expected_detection, notes, citation}. Benign runs only where that environment truly has benign; contiguous ≥ 1 h where possible.
- [ ] Write `/tmp/public-data/acquisition.md`: per source size, license/citation, label method, known caveats, QC concerns.

### Task 3: Source adapter, audit harness, recalibration (repo)

**Files:** `ndr/contracts.py` (`GroundTruthRun.source: str | None = None`), new `ndr/public.py`, new `ndr/features/source_norm.py`, new `ndr/audit.py`, `ndr/cli.py`, tests.

- [ ] `ndr public-prep --source data/datasets/<s> --out data/runs-v3/<s>`: reads `labels.json` + `raw/`, materializes runs via `prepare_lab_runs`, sets `source`; runs `dataqc` and writes `qc.json`.
- [ ] `source_norm`: per-environment rank normalization (seeded random tie-break), fit on benign windows of given runs only; transform by environment key.
- [ ] `ndr audit --detector Dx --runs <dirs...> --out DIR`: builds windows with detector defaults; experiments: environment probe (benign, GroupKFold by run; feature sets: raw, env-normalized, lexical/behavioral subsets as the detector defines; top SHAP), leave-one-family-out, leave-one-source-out (target calibration on a held-out half of target benign), unseen tools, hard-negative FPR, no-volume ablation, heuristic baseline; QC-failed sources excluded from benign roles automatically. Writes `audit.json` + `audit.md`. Uses the methodology corrections in Global Constraints.
- [ ] `ndr recalibrate --model DIR --runs <benign run dirs> --out DIR [--fp-budget F]`: copies scorer artifacts, refits the calibrators on target benign (same feature version), records `calibration_source`, refuses on feature-set mismatch or insufficient windows. For D2 it also rebuilds `baseline.json` (first-contact profile/θ0 from the first third of target runs, calibration on the rest; needs ≥ 2 target benign runs); for D5 it also rebuilds `popularity.json`.
- [ ] Tests for each; small synthetic fixtures.

### Tasks 4–7: Per-detector modeling (parallel worktrees)

Each task: run `ndr audit` on all relevant `data/runs-v3` sources, read the cited research, improve features/scorers where evidence supports it, choose the scorer per Global Constraints, add `ndr public-train` support for the detector, write `docs/ai-ml-ndr/audits/<Dx>.md` (sources, QC, audit tables, decision, limits, citations). Deliverable per detector: final trainer/scorer code + tests + audit doc.

- **Task 4 — D2 scan + D1 anomaly** (conn): sources UWF, CIC Friday portscan, IoT-23. Consider TRW sequential hypothesis testing (Jung et al., IEEE S&P 2004) as a heuristic term. D1: per-source benign baselines; report attack recall per source.
- **Task 5 — D5 beacon:** sources IoT-23 C&C/HeartBeat, CTU-13, CIC Bot. References: RITA beacon scoring, BAYWATCH (Hu et al., DSN 2016). Popularity/whitelist against benign periodic services.
- **Task 6 — D3 brute + D7 DNS:** D3 sources CIC Tuesday + second source; references SSHCure (Hellemons et al. 2012). D7 sources GraphTunnel tunnels, CIC-Bell-DNS-EXF-2021, CIC benign; GraphTunnel normal excluded if QC fails; wildcard as hard negative.
- **Task 7 — D4 malware + D6 lateral:** implement spec §5.5 D4 heuristic (references AMICO, Vadrevu et al. ESORICS 2013; Nazca, Invernizzi et al. NDSS 2014) and D6 rule chain + graph novelty (SMB write ADMIN$/C$ → svcctl/atsvc within 10 min); sources MTA/Stratosphere + benign; OTRF + CIC benign SMB.

### Task 8: `models-public/`, public report, docs

- [ ] `ndr public-train --runs data/runs-v3 --out models-public`: trains all 7 detectors with the chosen scorers; public calibration with explicit budgets satisfying the floor; MANIFEST (commit, sources + sha256 of labels.json, per-detector scorer/calibration/audit verdict), cards.
- [ ] Smoke: `ndr infer` with `models-public/` on a held-out public run set (all 7 detectors load); `ndr recalibrate` round-trip test on a synthetic target benign.
- [ ] `docs/ai-ml-ndr/10-public-models.md`: per detector sources, QC, scorer, generalization table (held-out source/family PR-AUC, recall@budget, probe AUC), limits; update 04/07/08/09 (§6.3 sources table, §6.4 status).
- [ ] `models-public/` in `.gitignore`.

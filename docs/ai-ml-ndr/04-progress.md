# Tiến độ triển khai NDR + AI/ML

> Cập nhật lần cuối: 2026-12-10  
> Nguồn phase/detector: [`03-implementation-plan.md`](./03-implementation-plan.md) (P0–P4, D1–D9)  
> Quy ước trạng thái: `Chưa bắt đầu` · `Đang làm` · `Hoàn thành (synthetic)` · `Hoàn thành (lab)` · `Tạm hoãn`

## 1. Tổng quan

| Hạng mục | Trạng thái | Bằng chứng | Ghi chú |
|---|---|---|---|
| ML foundation + D1 | Đang làm | `ndr/anomaly/`; conformal calibration v2 | Model v1 (isotonic/guard) đã thay; chờ benign PVE ≥ 7 ngày để calibrate |
| D5 beaconing | Đang làm | `ndr/beacon/`, `ndr/synth/beacon.py` | v2: heuristic RITA + iforest + novelty đích, Bonferroni m=3, hai mức 15m/1h; v1 lgbm/isotonic đã thay |
| D7 DNS tunneling | Đang làm | `ndr/dns/`, `ndr/features/dns.py`, `ndr/synth/dns.py` | v2: lgbm lexical pretrain public + heuristic; calibrate trên benign lab |
| D2 port scan | Đang làm | `ndr/scan/`, `ndr/features/scan.py`, `ndr/synth/scan.py` | v2: heuristic, calibrate trên benign lab |
| D3 brute force | Đang làm | `ndr/brute/`, `ndr/features/brute.py`, `ndr/synth/brute.py` | v2: heuristic; không có model public vì thiếu benign auth window, threshold chỉ từ benign target |
| D4 malware download | Đang làm | `ndr/malware/`, `ndr/features/malware.py`, `ndr/synth/malware.py` | v2: lgbm; chờ lab malware để calibrate |
| D6 lateral movement | Đang làm | `ndr/lateral/`, `ndr/features/lateral.py`, `ndr/synth/lateral.py` | v2: lgbm; rule chuỗi để Plan 2, chờ Windows victim để calibrate |
| D8 risk fusion | Hoàn thành (synthetic) | `ndr/risk/`; `uv run ndr prelab-demo --workdir /tmp/ndr-prelab-v2 --seed 42` | 591 raw alerts → 56 alerts; reduction 90.52%; MITRE 100%; 21 critical/25 high/10 medium |
| D9 mock LLM triage | Hoàn thành (synthetic) | `ndr/llm/`; `uv run ndr llm-eval --out /tmp/ndr-llm-eval.json` | 6/6 eval alerts; schema/MITRE/evidence/actionability 1.00; hallucination 0.00 |
| LLM remote provider | Đang làm | `ndr/llm/provider.py`, `tests/unit/test_llm_provider.py`; runbook `05-kaggle-ngrok-llm.md` | OpenAI-compatible/ngrok client; chưa chạy GPU Kaggle thật |
| Response guardrail | Hoàn thành (synthetic) | `ndr/response/`; `uv run ndr response-sim ...` | v1 demo: 35 allowed, 5 denied (4 risk, 1 confidence); prelab v2: 21 allowed/35 denied; allowlist/TTL/rate-limit/rollback covered by tests |
| E2E prelab | Hoàn thành (synthetic) | `ndr/prelab.py`; `uv run ndr prelab-demo --workdir /tmp/ndr-prelab-v2 --seed 42` | 6 attack scenarios; risk 591 → 56 (90.52% reduction); 46 triage; 21 allowed/35 denied |
| Dataset-first public baseline | Đang làm | `ndr/datasets.py`; `uv run ndr dataset-prep`; `uv run ndr dataset-train` | Public chỉ feature dev/robustness (07); `dataset-train` skip detector thiếu benign calibration floor; D6 synthetic |
| Docker inference | Đang làm | `Dockerfile`, `ndr/runtime.py`, `deploy/`; `docker build -t ndr-ml:v2 .` pass | Image code-only, model mount lúc chạy; chưa chạy target ML VM/ELK |
| NDR thật (Zeek/ELK) | Đang làm | Tài liệu thiết kế; chưa có log Zeek/lab thật | Cần chốt schema, mẫu log, ECS/index template |

## 2. Tiến độ theo pha

| Pha | Gate | Trạng thái | Đã có | Còn thiếu |
|---|---|---|---|---|
| P0 — Nền tảng dữ liệu và baseline | Replay 6 kịch bản; baseline rule-only | Đang làm | Synthetic harness, contracts, public dataset adapters, D1–D7 corpus, Docker inference | Log Zeek target, ECS/index template, Filebeat/bus, baseline rule-only |
| P1 — Anomaly detection real-time | Score end-to-end; FP trong ngưỡng | Đang làm | D1 offline pipeline + tests; threshold/FP report | Bus/Redis, inference service, Elasticsearch/Kibana dashboard |
| P2 — Supervised detectors | Mỗi kịch bản đạt ngưỡng tối thiểu | Đang làm | D2/D3/D4/D5/D6/D7 code v2 + synthetic tests; public chỉ feature/robustness | Xác nhận lại trên log lab thật; D4/D6 chưa lab |
| P3 — Risk fusion, response, LLM | Alert queue; auto-block an toàn | Đang làm | D8 risk fusion; D9 mock triage; response simulator; E2E 6 kịch bản synthetic | Kibana triage/feedback, LLM provider thật, alert queue thật |
| P4 — MLOps, đánh giá cuối, demo | Tái lập + demo thành công | Đang làm | Docker image + inference runtime; dataset/model summaries | MLflow registry, CI, drift, shadow/canary, báo cáo cuối |

## 3. Detector

| ID | Model | Trạng thái | Artifact | Metric synthetic | Ghi chú |
|---|---|---|---|---|---|
| D1 | `anomaly_iforest` | Đang làm | `ndr/anomaly/` | Test pipeline xanh | Conformal calibration; model v1 đã thay, chờ benign PVE để calibrate |
| D2 | `scan_heuristic` | Đang làm | `ndr/scan/` | Test pipeline xanh | Heuristic conn 5 phút; model v1 đã thay |
| D3 | `brute_heuristic` | Đang làm | `ndr/brute/` | Test pipeline xanh | Heuristic `ssh`/`ftp`; không có model public vì thiếu benign auth window |
| D4 | `malware_lgbm` | Đang làm | `ndr/malware/` | Test pipeline xanh | Join `http/files/ssl/intel`; chờ lab malware |
| D5 | `beaconing_heuristic_iforest` | Đang làm | `ndr/beacon/` | Test pipeline xanh | Heuristic RITA + iforest + novelty, m=3, hai mức 15m/1h |
| D6 | `lateral_lgbm` | Đang làm | `ndr/lateral/` | Test pipeline xanh | SMB/DCE-RPC; chờ Windows victim |
| D7 | `dns_tunnel_lgbm` | Đang làm | `ndr/dns/` | Test pipeline xanh | Lgbm lexical pretrain public + heuristic, calibrate benign lab |
| D8 | `risk_scorecard` | Hoàn thành (synthetic) | `ndr/risk/` | 591 raw → 56 alerts; reduction 90.52%; MITRE 100%; 21 critical/25 high/10 medium | Base theo efp/ngày; D5/D7 tạo alert; D2/D3/D4/D6 thêm rule; D1 corroboration +10; dedup 30 phút |
| D9 | `llm_triage` | Hoàn thành (synthetic) | `ndr/llm/` | 6 eval alerts; schema/MITRE/evidence/actionability 1.00; hallucination 0.00 | Mock provider deterministic; RAG playbook; strict JSON; redaction; audit; chưa gọi LLM thật |

> Từ 2026-12-12 (lab-v3): D2/D3/D5/D6/D7 dùng hai thành phần LightGBM + Isolation Forest, Bonferroni `m = 2`; D5 vẫn hai mức 15 phút/1 h nhưng calibrate riêng; D1 chỉ iforest. Chi tiết: [`11-lab-ml.md`](./11-lab-ml.md).

## 4. Nhật ký milestone

| Ngày | Milestone | Kết quả | Bằng chứng |
|---|---|---|---|
| 2026-11-14 | ML foundation + D1 | 22 tests; 280 detections; attack recall 0.75; 1 FP/4 h = 6 FP/day; fast scan/beacon/exfil detected, slow scan missed | `uv run pytest -q`; `uv run ndr demo --workdir /tmp/ndr-demo --seed 42` |
| 2026-11-14 | D5 beaconing | 29 tests toàn bộ; 309 detections; attack recall 1.00; metadata `test_recall=1.00`, `test_fp_per_day=0.00`; report toàn bộ benign 3 FP/3 h = 24 FP/day (tính cả train/val) | `uv run pytest -q`; `uv run ndr beacon-demo --workdir /tmp/ndr-beacon-demo --seed 42` |
| 2026-11-14 | D7 DNS tunneling | 43 tests toàn bộ; 971 detections; attack recall 1.00; 6/6 attack runs detected; metadata `test_recall=1.00`, `test_fp_per_day=0.00`; report 1 FP/3 h = 8 FP/day | `uv run pytest -q`; `uv run ndr dns-demo --workdir /tmp/ndr-dns-demo --seed 42` |
| 2026-11-14 | D8 risk fusion | 57 tests toàn bộ; 58 raw D5/D7 alerts → 16 alerts; reduction 72.41%; MITRE coverage 100%; 12 critical/4 low; 4 D1 corroboration events | `uv run pytest -q`; `uv run ndr risk-demo --workdir /tmp/ndr-risk-demo --seed 42` |
| 2026-11-14 | Pre-lab D2/D3/D4/D6/D9 + response + E2E | 158 tests toàn bộ; D2 215, D3 66, D4 384, D6 54 detections; cả 6 detector supervised recall 1.00, test FP/day 0.00; risk 135 → 40 (70.37%); 36 triage; 35 allowed/5 denied | `uv run pytest -q`; `uv run ndr prelab-demo --workdir /tmp/ndr-prelab --seed 42`; 4 detector demos; `uv run ndr llm-eval` |
| 2026-11-19 | LLM provider OpenAI-compatible/ngrok | Thêm `OpenAICompatibleProvider`, CLI `--provider openai`, env `NDR_LLM_*`, test request/auth/error/guardrail; runbook Kaggle+ngrok | `uv run pytest -q tests/unit/test_llm_provider.py`; `uv run ndr llm-eval --help` |
| 2026-11-25 | Dataset-first public training + Docker inference | 216 tests; `dataset-prep` D1 72 / D2 78 / D3 12 / D4 12 / D5 51 / D6 12 / D7 36; train 7/7 model; `ndr-ml:0.2.0` smoke D3=1, D7=6, 3 alerts; image `sha256:086af15b...`; package `dist/ndr-ml-0.2.0.tar.gz` sha256 `4170e18a...` | `uv run pytest -q`; `uv run ndr dataset-prep --root data/datasets --out data/runs`; `uv run ndr dataset-train --runs data/runs --models models`; `docker build -t ndr-ml:0.2.0 .`; `docker run --rm -v /tmp/ndr-smoke-out:/work ndr-ml:0.2.0 infer --runs /opt/ndr/smoke/runs --models /models --workdir /work` |
| 2026-11-25 | PVE benign collection lab | PVE `100.109.237.28`; CT 200 `ndr-victim` `10.77.0.10`, CT 201 `ndr-attacker` `10.77.0.20`, CT 202 `ndr-service` `10.77.0.30`; all `/32` via host gateway `10.77.0.1`; split internal/external tcpdump on `vmbr1`; benign generator + 24h capture; 6-min smoke: D7 8 non-alert, D5 1 FP (DNS periodic) | `pct list`; `systemctl status ndr-benign`; `tcpdump -i vmbr1 -Q in` (internal), `tcpdump -i vmbr1` (external); replay via `scripts/zeek-docker`; `uv run ndr infer --runs /tmp/benign-runs --models models` |
| 2026-12-05 | Lab attack corpus + lab models | 26h laptop benign split 6 runs; 24 attack runs (D2/D3/D5/D7); D1 lab model threshold 1.0; D5 lab threshold 0.8 (6/6 attack windows, 3/4917 benign windows); D7 public backbone + lab calibration threshold 0.95 (9/9 attack, 0/3560 benign); D2/D3 public baseline retained; `ndr-ml:lab` smoke 10 detections / 2 alerts | `build_attack_dataset.py`; `train_lab_models.py`; `score_dns`/`score_beacon`; `docker build --build-arg MODELS_DIR=models-lab -t ndr-ml:lab .`; `docker run ... infer --runs /opt/ndr/smoke/runs` |
| 2026-12-10 | ML v2 core | Scorer/calibration v2 (conformal p-value, Bonferroni, sliding window), split manifest + `lab-train`/`lab-eval`, metric theo run; trên split v0 cả 5 detector (D1/D2/D3/D5/D7) bị skip vì thiếu benign calibration window ở ngân sách production; synthetic tests xanh | `uv run pytest -q`; `uv run ndr lab-train --runs data/lab --splits configs/lab-splits.json --out models-lab`; `uv run ndr lab-eval --runs data/lab --splits configs/lab-splits.json --models models-lab --workdir data/lab/eval` |
| 2026-12-11 | Public models D1–D7 | 7/7 model trong `models-public/`: D1 iforest corroboration, D2–D7 heuristic (probe fail hoặc không khả dụng). `public-eval` alert-level: D1 0/11 (corroboration-only), D2 3/3 + CIC 12.91 alert/ngày (detector 3.35), D3 3/3 + 0 FP/ngày, D4 28/32 + Friday 92.65 alert/ngày (detector 25.25), D5 7/13 + 32.29 alert/ngày (detector 38.74; gộp CIC bot theo bot), D6 15/20 + 0 FP/ngày, D7 51/51; CIC 0 FP, university 1 272 alert/ngày (resolver/forwarder). Full suite xanh; ngưỡng vẫn phải recalibrate trên benign PVE | `uv run pytest -q`; `uv run ndr public-train --runs data/runs-v3 --configs configs/public --out models-public` (build từng detector do guard 7 GB); `uv run ndr infer` + `ndr recalibrate` smoke D2/D5/D7 |
| 2026-12-12 | Lab-v3 + stream worker | Corpus lab PVE 9 ngày (949 run: 859 benign + 90 attack; train 12-12/13/19, calibration 12-14..16/20, report 12-17/18); capture tách internal/external, replay ghim Zeek 9.0.1 + Suricata 8 + ET Open snapshot, benign cắt theo host; model hai thành phần (LightGBM + Isolation Forest) cho D2/D3/D5/D6/D7 với calibration conformal theo mức/ngân sách FP/ngày, D1 iforest; `ndr stream` (Redis → worker → `ndr-ml-*`), D8 gộp ML + notice + Suricata, bộ bàn giao VMware. Report split (41 attack, 179 benign): `full` 32/41 = 0,780 (plain 19/23 = 0,826, evasive 13/18 = 0,722), FP/ngày 0,268 (CI 0,032–0,969); Zeek 9/41 = 0,220, evasive 0/18, FP 0; heuristic 26/41 = 0,634, FP 2,682. Quyết định PVE: D5/D6 tạm giữ LightGBM, D2/D3/D7 lùi baseline, D1 iforest; probe VMware chưa đo; chi tiết [11](./11-lab-ml.md) và audit `audits/lab-v3.md` | `uv run ndr labgen inventory --json`; `lab/pve/daily.sh --day <ngày>`; `uv run ndr lab-train --runs data/lab-v3 --splits configs/lab-v3-splits.json --out models-lab-v3`; `uv run ndr lab-eval --runs data/lab-v3 --models models-lab-v3 --compare --out data/lab-v3/eval/eval.json`; `uv run ndr lab-eval --runs data/lab-v3 --models models-lab-v3 --compare --match-budget --out data/lab-v3/eval/eval-matched.json`; `uv run ndr stream --config <toml>` |

### Ghi chú dataset-first + Docker

- `dataset-prep` tạo 7 run root; D6 vẫn synthetic vì chưa có public SMB/DCE-RPC đủ 6 attack run.
- **v1 (lịch sử)**: public models là baseline, metadata đạt recall 1.00 / FP 0 trên split public synthetic; số này không còn dùng vì v2 skip detector thiếu calibration floor.
- **v1 (lịch sử)**: `ndr-ml:0.2.0` chứa code + `models/` + smoke runs; image v2 chỉ chứa code, model mount lúc chạy.
- Chưa chạy target ML VM, chưa export ELK thật, chưa shadow mode; các bước này cần `ML_HOST`, SSH sensor, ES API key/CA.
- `dist/ndr-ml-0.2.0.tar.gz` là artifact local, đã gitignore; không chứa secret.

### Ghi chú triển khai D8

- D5/D7 là nguồn alert; D1 chỉ corroboration. Dedup theo `(rule, entity)` trong chuỗi 30 phút; C2 và DNS tunneling cùng `src_ip` trong 30 phút tăng `detectors_agree`/`kill_chain_advance`.
- `AlertEvent` thêm `first_seen`, `last_seen`, `count`, `reasons` (additive, schema 1.0). Enrichment đọc từ JSON key theo `src_ip`; không có nguồn thật nên demo dùng `demo_enrichment()`.
- Demo hiện tại không có cặp D5/D7 trùng thời gian nên `agreement_alerts=0`; agreement/kill-chain được unit test xác nhận.

### Ghi chú triển khai pre-lab (D2/D3/D4/D6/D9/response)

> Các ghi chú v1 dưới đây (isotonic, split 6/3/3, threshold guard) chỉ còn giá trị lịch sử; v2 dùng conformal calibration và split manifest ([09](./09-ml-redesign.md) §4.2, §7).

- **D6 edge semantics**: `new_host_pair_count`/`graph_new_edges` đếm cặp `(src,dst)` unique; `smb_unique_dsts` chỉ mapping+file, `graph_out_degree` dùng toàn bộ SMB/DCE. Report vẫn có 1 benign window (software deploy) = 8 FP/day; metadata held-out `test_fp_per_day=0.00`.
- **D9**: chỉ high/critical; MockProvider deterministic, không network; strict schema; MITRE phải khớp alert; redaction secret; audit JSONL có `prompt_sha256`.
- **Response**: allowlist `.129`, risk >=85, confidence >=0.9, TTL 3600, rate limit 10/phút; rollback chỉ trong simulator; không gọi firewall thật.
- **E2E**: `prelab-demo` chạy D1–D7, risk, D9, response; D1 chỉ corroboration, 6 scenario alert là D2–D7. Response demo 35 allowed/5 denied vì 4 alert low risk và 1 alert confidence thấp; chưa có alert nguồn `.129` nên allowlist denial được unit test phủ.

### Ghi chú triển khai D7

- Nhịp benign nhanh hơn plan: browsing 1–4 s, update 25 ± 5 s, AV 20 ± 3 s. Lý do: `DNS_MIN_EVENTS=10` cho mỗi cửa sổ 5 phút `(host, parent)`; nhịp 60 s/30 s của plan chỉ tạo 5–10 query/cửa sổ nên gần như không có snapshot benign.
- Split benign là `[:3]/[3:5]/[5:]` (6/3/3 run) thay vì `[:4]/[4:5]/[5:]` (7/2/3). Split của plan chỉ có browsing trong validation, khiến CDN/AV/update benign vượt threshold và `test_fp_per_day=23904`; split hiện tại đưa FP về 0.

### Ghi chú tích hợp lab (raw Zeek + ELK)

- Phạm vi lab hiện tại: D1 anomaly, D2 port scan, D3 brute force, D5 C2 beaconing, D7 DNS tunneling. **D4 malware download và D6 lateral movement tạm hoãn** vì lab chưa có kịch bản malware và chưa có Windows SMB victim.
- `ndr lab-prep --raw <zeek-current> --raw <zeek-archive> --manifest data/lab/runs.json --out data/lab/runs`: đọc raw JSON `conn/dns/ssh/ftp.log` (kể cả `.gz`), cắt theo `run.json` manifest, dedup theo `uid`/nội dung, tạo đúng contract `<run>/run.json` + `<log>.jsonl`. Output phải là thư mục rỗng để tránh run cũ.
- `ndr lab-eval --runs data/lab --splits configs/lab-splits.json --models models-lab --workdir data/lab/eval`: chạy các detector đã train trên đúng tập Report của split manifest, ghi detection/report/risk/alerts/summary/lab.md. Không train lại; calibration đã nằm trong `lab-train`.
- `ndr elk-export --alerts data/lab/eval/alerts.jsonl --index ndr-alerts`: ghi alert vào Elasticsearch qua `NDR_ES_URL` + `NDR_ES_API_KEY` hoặc user/password, CA qua `NDR_ES_CA_CERT`; thêm `@timestamp` cho Kibana data view `ndr-alerts*`.
- Raw Zeek JSON được dùng thay vì `filebeat-*` ECS vì schema `ndr.zeek` hiện tại đọc `id.orig_h`, `resp_mime_types`, `resp_fuids`, `server_name`. Filebeat/ECS adapter vẫn là việc riêng.
- Không có auto-block/pfSense trong adapter này; response vẫn là simulator.

## 5. Việc tiếp theo

1. Thu benign PVE ≥ 7 ngày liên tục + attack chồng lên benign cùng môi trường (spec [09](./09-ml-redesign.md) §6.2): train ngày 1–2, calibration ngày 3–5, report ngày 6–7.
2. Plan 2: §6.4 source-norm + environment probe, D4 heuristic, D6 rule chuỗi.
3. Chạy `lab-eval` trên corpus PVE và báo cáo theo §7.2 (recall theo run, FP/ngày, CI).

## 6. Cách cập nhật

- Mỗi milestone: thêm một dòng vào `## 4. Nhật ký milestone`, cập nhật đúng dòng phase/detector liên quan; không xóa lịch sử.
- Chỉ dùng `Hoàn thành (lab)` khi đã có log Zeek thật + `run.json` + replay tất định; nếu chỉ có synthetic thì dùng `Hoàn thành (synthetic)`.
- Mỗi metric phải ghi kèm command và seed đã tạo ra nó.
- Nếu một detector bị tạm dừng, đổi trạng thái thành `Tạm hoãn` và ghi lý do trong cột ghi chú.

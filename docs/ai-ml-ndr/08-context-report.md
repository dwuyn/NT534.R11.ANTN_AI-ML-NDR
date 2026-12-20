# Báo cáo ngữ cảnh đồ án NDR + ML/LLM

> Tài liệu handoff cho người tiếp nhận codebase.  
> Cập nhật: 2026-12-10.  
> Trạng thái: code ML v2 trong repo; chưa có model v2 huấn luyện trên lab (chờ benign/attack PVE theo [09](./09-ml-redesign.md) §6.2).

---

## 1. Tóm tắt điều hành

Đồ án bổ sung lớp AI/ML/LLM vào hệ thống NDR hiện có (Zeek + Suricata + Filebeat + Elasticsearch/Kibana + response automation).

Nguyên tắc:

```text
Rule-first, ML-augmented, LLM-assisted.
Metadata-only, không đọc payload.
Không auto-block; con người quyết định.
```

Ba lớp chính:

1. **ML detection**: D1 anomaly + D2–D7 detector (heuristic / iforest / lgbm theo §5 của 09).
2. **Risk fusion**: D8 deterministic, gộp alert, dedup, risk scorecard, MITRE.
3. **LLM triage**: D9 giải thích alert high/critical; response simulator chỉ đề xuất.

Pipeline hiện tại là **batch/offline**, chưa phải streaming real-time.

---

## 2. Phạm vi và giới hạn

### Đã có

- Code D1–D7 v2: window trượt, feature, scorer, conformal calibration, split manifest, train/eval theo run.
- D8 risk fusion (base theo expected FP/ngày).
- D9 mock LLM + OpenAI-compatible provider.
- Response policy simulator.
- Synthetic corpus + public dataset adapters.
- Docker image code-only; model mount lúc chạy.
- ELK alert export.

### Chưa có

- Benign/attack PVE đúng §6.2 (≥ 7 ngày, attack chồng benign).
- Model v2 huấn luyện/calibrate trên lab.
- D6 real SMB dataset; D6 hiện synthetic.
- Real-time streaming (Kafka/Redis).
- Tích hợp pfSense thật.

### Không được claim

```text
Không claim model 1.0 là lab/production.
Không claim auto-block.
Không claim đã validate trên NDR thật.
```

---

## 3. Kiến trúc hệ thống NDR hiện có

Lab NDR:

```text
Sensor 192.168.230.130
  Zeek 9.0.1
  Suricata
  Filebeat

ELK 192.168.230.131
  Elasticsearch 9.5.6
  Kibana 9.5.6

pfSense 192.168.230.2
  response automation / blocked_ips
```

Vùng mạng:

```text
LAN     192.168.217.0/24
MGMT    192.168.230.0/24
WAN     192.168.85.0/24
```

---

## 4. Kiến trúc AI/ML/LLM

```mermaid
flowchart LR
    A[Zeek logs] --> B[Parser / run adapter]
    B --> C[Window + feature builder]
    C --> D1[D1 anomaly]
    C --> D2[D2 scan]
    C --> D3[D3 brute]
    C --> D4[D4 malware]
    C --> D5[D5 beacon]
    C --> D6[D6 lateral]
    C --> D7[D7 DNS tunnel]
    D1 --> D8[D8 risk fusion]
    D2 --> D8
    D3 --> D8
    D4 --> D8
    D5 --> D8
    D6 --> D8
    D7 --> D8
    D8 --> ALERT[AlertEvent]
    ALERT --> D9[D9 LLM triage]
    ALERT --> RESP[Response policy simulator]
    D9 --> HUMAN[Human approval]
    RESP --> HUMAN
    D8 --> ELK[Elasticsearch ndr-alerts]
```

Điểm quan trọng:

- D1 **không tạo alert cuối**; chỉ corroboration.
- D2–D7 là seed alert.
- D9 và response là **hai nhánh song song**, không phụ thuộc nhau.
- D9 không gọi response; response không dùng LLM.
- Human approval là cổng cuối.

**Luồng streaming v3 (bổ sung cho batch):**

```mermaid
flowchart LR
  RAW[Zeek + Suricata raw trên sensor] --> FB2[Filebeat#2<br/>registry + disk queue riêng]
  FB2 --> RDS[(Redis list<br/>ndr:raw → ndr:processing)]
  RDS --> SW[ndr stream<br/>micro-batch 60 s, state 6 h]
  ES2[(ES<br/>Filebeat#1)] -->|khởi động lại: 6 h log| SW
  SW --> IDX1[(ndr-ml-detections)]
  SW --> IDX2[(ndr-ml-alerts)]
  SW --> IDX3[(ndr-ml-health)]
  IDX2 --> KIB[Kibana rule ndr-ml-*]
  KIB --> RESP2[ndr-response<br/>alert-only mặc định]
```

- `ndr stream` dùng chung code feature/scoring với `ndr infer`; `_id` idempotent theo detector + entity + window + level, Redis entry chỉ `LREM` sau khi batch ghi ES xong.
- ES lỗi → spool JSONL trên đĩa; model chỉ được nạp khi qua `SHA256SUMS`, đúng `feature_set_version` và `calibration_source == "target"`.
- Heartbeat mỗi phút vào `ndr-ml-health`; Kibana báo khi mất heartbeat > 5 phút.
- Chi tiết: [`11-lab-ml.md`](./11-lab-ml.md) §6–§7.

---

## 5. Data contract

### 5.1. Input Zeek

Parser hiện đọc được:

```text
conn, dns, ssh, ftp, http, files, ssl,
intel, smb_mapping, smb_files, dce_rpc
```

Parser hỗ trợ cả:

```text
nested id:    {"id": {"orig_h": ...}}
flat Zeek:    {"id.orig_h": ...}
```

### 5.2. FeatureSnapshot

```text
snapshot_id
feature_set_version
window {start, end, size_sec}
entity {type, src_ip, dst_ip, domain, ...}
features {name: float}
context {conn_count, uids, ...}
label
```

### 5.3. DetectionEvent

```text
timestamp
rule {id, name, version}
model {name, version, type}
score
threshold
is_alert
top_features [{name, value, z, shap}]
entity
window
uids
snapshot_id
```

### 5.4. AlertEvent

```text
alert_id
timestamp / first_seen / last_seen
risk 0..100
level low|medium|high|critical
count
confidence
reasons
scenario
entities
evidence {detections, uids, models, rules, anomaly_detections}
mitre {tactic, technique}
response
ai
```

### 5.5. TriageResult

```text
alert_id
summary
evidence
hypotheses
actions
mitre
confidence
caveats
model
```

---

## 6. Pipeline ML chi tiết

```text
Zeek log
→ parse record
→ group theo entity + window
→ tính feature
→ model score
→ calibration
→ threshold
→ DetectionEvent
→ D8 fusion
→ AlertEvent
→ D9 / response
```

### 6.1. Calibration

D1–D7 dùng conformal benign-percentile calibrator (spec [09](./09-ml-redesign.md) §4.2–4.3); không còn isotonic, `ensure_above_benign` hay min-max clip.

```text
B        = raw score benign calibration (cùng môi trường, khác thời gian train/report)
T_cal    = số ngày quan sát của B
p        = (#{b ∈ B : b ≥ s} + 1) / (|B| + 1)
score    = 1 − p
W_day    = |B| / T_cal
efp_day  = p × W_day
alpha    = min(F / W_day, 0.01)
threshold = 1 − alpha
is_alert = score ≥ threshold AND guard_rule(snapshot)
```

- Độ phân giải: `|B| ≥ max(2, m)/alpha`, `m` = số thành phần Bonferroni (D5 có `m = 3`). Thiếu window → trainer raise `InsufficientBenignWindows` và `lab-train` skip detector, không tạo model giả.
- Nhiều thành phần: calibrate từng cái rồi gộp `p = min(1, m × min_i p_i)`.
- `p` không bao giờ 0; `beyond_benign_range` khi `p = 1/(|B|+1)`.
- `DetectionEvent.rarity` mang `p_value`, `expected_fp_per_day`, `beyond_benign_range`.

### 6.2. SHAP

Chỉ scorer `lgbm` (D4/D6/D7) dùng native TreeSHAP.

- SHAP giải thích vì sao score cao; không phải xác suất, không phải nhân quả.
- D1 dùng z-score top feature.
- D2/D3/D5 heuristic giải thích bằng đóng góp từng số hạng.

---

## 7. Danh mục detector

| ID | Tên | Scorer | Input | Entity/window | Feature | Rule | MITRE/stage |
|---|---|---|---|---|---|---|---|
| D1 | Anomaly | iforest + conformal | conn | host/300s | 11 | `NDR-ML-ANOM-001` | corroboration |
| D2 | Port scan | heuristic | conn | src/300s | 17 | `NDR-ML-SCAN-001` | TA0007, T1046, stage 1 |
| D3 | Brute force | heuristic | ssh/ftp/conn | (src,service)/300s | 10 | `NDR-ML-BRUTE-001` | TA0006, T1110, stage 2 |
| D4 | Malware download | heuristic | http/files/ssl/intel | HTTP request/1s | 30 | `NDR-ML-MALWARE-001` | TA0011, T1105, stage 3 |
| D5 | C2 beacon | public: heuristic; lab: heuristic + iforest + novelty, 2 mức | conn | host pair/900s (suspicion), 3600s (confirmed) | 35 | `NDR-ML-BEACON-001` | TA0011, T1071.001/T1573, stage 4 |
| D6 | Lateral movement | heuristic rule | smb_mapping/smb_files/dce_rpc | src/600s | 19 | `NDR-ML-LATERAL-001` | TA0008/TA0002, T1021.002/T1569.002, stage 5 |
| D7 | DNS tunnel | public: heuristic; lab: lgbm lexical + heuristic | dns | host-domain/300s | 30 | `NDR-ML-DNS-001` | TA0010/TA0011, T1048/T1071.004, stage 6 |

Model public chọn theo §6.4: D1 iforest fail probe → chỉ corroboration; D2/D3/D4/D5/D6/D7 dùng heuristic. D5 lab vẫn gộp 3 thành phần Bonferroni `m = 3`; D7 có nhánh lgbm lexical cho lab. D3 public chỉ guard-limited vì benign CIC không có failed auth. Chi tiết trong `10-public-models.md` và `audits/D*.md`.

## 8. D8 — Risk fusion

D8 là scorecard deterministic, không train.

```text
Input: DetectionEvent D1–D7
→ lọc is_alert
→ dedup (rule.id, entity_key)
→ correlation 30 phút
→ D1 corroboration
→ detector agreement
→ kill-chain advance
→ enrichment
→ risk score
→ MITRE
→ AlertEvent
```

Risk base:

```text
base = clamp(70 − 15 × log10(max(efp_day, 0.01)), 0, 100)
       # efp 10/ngày → 55 · 1/ngày → 70 · 0.1/ngày → 85 · ≤ 0.01/ngày → 100
risk = base(seed detection mạnh nhất)
     + 10 nếu D1 cùng host vượt ngưỡng trong 30 phút    # D1 không làm base
     + 10 intel
     + 10 asset critical
     + 10 detector agreement
     + 5  kill-chain advance
     - 10 allowlist
     - 10 historical FP > 0.5
```

Level:

```text
critical >=85
high >=70
medium >=40
low <40
```

D8 chỉ khuyến nghị response; không auto-block.

---

## 9. D9 — LLM triage

Luồng:

```text
Alert high/critical
→ build prompt từ alert + playbook RAG
→ LLM (mock hoặc OpenAI-compatible)
→ strict JSON TriageOutput
→ guardrail
→ TriageResult
→ audit JSONL
```

Guardrail:

- schema chặt;
- MITRE phải khớp alert;
- evidence phải có thật;
- redact secret;
- audit `prompt_sha256`;
- không auto-block.

Provider:

```text
MockProvider: deterministic, không network
OpenAICompatibleProvider: gọi endpoint /v1
```

Eval hiện tại:

```text
6 alert
schema 1.00
MITRE 1.00
evidence 1.00
actionability 1.00
hallucination 0.00
```

Đây là eval harness, không phải đánh giá LLM thật trên lab.

---

## 10. Response policy

```text
risk >=85
confidence >=0.9
allowlist 192.168.217.129
TTL 3600s
rate limit 10/phút
```

Hành động:

```text
apply / deny / rollback / audit
```

Chỉ là simulator:

- không gọi pfSense;
- không chặn thật;
- con người duyệt.

Demo E2E:

```text
35 allowed
5 denied
0 allowlisted
```

---

## 11. Dataset

### 11.1. Synthetic

Dùng cho demo:

```text
D1: 4 benign + 4 attack
D2–D7: 6 benign + 6 attack
```

Generator:

```text
ndr/synth/generate.py
ndr/synth/scan.py
ndr/synth/brute.py
ndr/synth/malware.py
ndr/synth/beacon.py
ndr/synth/lateral.py
ndr/synth/dns.py
```

### 11.2. Public

| Nguồn | Dùng cho | Dung lượng |
|---|---|---:|
| UWF-ZeekData24 CSV | D1/D2 conn | 10 MB + 0.6 MB |
| CIC-IDS-2017 Monday/Tuesday/Friday | benign chung D1/D3/D4/D5/D7, D3 attack dev, D4 benign | 19.3 GB |
| IoT-23 | D1/D2/D5 benign + attack | ~12 GB |
| CTU-13 | D1/D5 attack-only report; D4 train/report | ~2.6 GB |
| CSE-CIC-IDS2018 | D3 SSH brute attack | ~2 GB |
| dns-tunnel-2023 (university-2016) | D7 môi trường thứ hai | ~1.5 GB |
| OTRF lateral (APT29) | D6 attack dev/report | ~1 GB |
| MTA PCAP | D4 attack/benign, SMB | 611 MB |
| GraphTunnel | D7 tunnel/wildcard/unknown | 234 MB |
| D6 synthetic | D6 fixture | generated |

UWF full Parquet sampled: **conn-only**, 27 cột, 50,444 rows/tuần. Không có ssh/http/smb/dns.

---

## 12. Kết quả hiện tại

### 12.1 Model public D1–D7 (2026-12-11)

`models-public/` có đủ 7 model, calibration public theo ngân sách và report split
riêng. Scorer: D1 iforest (corroboration-only), D2–D7 heuristic. Alert-level từ
`public-eval.json` (D8 dedup; CI 95%):

| Detector | Model | Run recall | Alert FP/ngày | Ngân sách |
|---|---|---|---:|---:|
| D1 | `anomaly_iforest` | 0/11 alert; 35 detection window | 0.00 alert; 19.55 detector | 5.0 |
| D2 | `scan_heuristic` | 3/3 = 1.000 | CIC 12.91; others 0; detector 3.35 | 24.0 |
| D3 | `brute_heuristic` | 3/3 = 1.000 | 0.00 (CI 0–23.82) | 24.0 |
| D4 | `malware_heuristic` | 28/32 = 0.875 | CIC 0; Friday 92.65; detector 25.25 | 24.0 |
| D5 | `beaconing_heuristic` | 7/13 = 0.538 | 32.29 alert; 38.74 detector | 24.0 |
| D6 | `lateral_rule` | 15/20 = 0.750 | 0.00 (CI 0–18.63) | 24.0 |
| D7 | `dns_tunnel_heuristic` | 51/51 = 1.000 | CIC 0; university 1 272 alert/ngày | 24.0 |

Chi tiết nguồn, lý do scorer, CI và hạn chế: [`10-public-models.md`](./10-public-models.md)
và [`audits/`](./audits/). Đây là số **public**; ngưỡng triển khai phải lấy từ benign
PVE của mạng đích.

### 12.2 Lab/PVE

Corpus lab-v3 thực tế 9 ngày PVE (train 3 ngày: 12-12, 12-13, 12-19; calibration 4 ngày: 12-14 → 12-16, 20; report 2 ngày: 12-17, 18; 949 run = 859 benign + 90 attack), mỗi detector hai thành phần LightGBM + Isolation Forest (D1 chỉ iforest), calibration conformal trên benign mạng đích với `F = 1` alert/ngày cho mỗi detector/mức D5. Nhánh đánh giá: Zeek script, Suricata, heuristic, iforest-only, full (và ablation `full_no_layer0`) trên cùng các run report.

| Detector | Model | Recall evasive (`full`, biến thể) | FP/ngày (`full`, rule) |
|---|---|---|---|
| D2 | scan (2 thành phần) | 0/4 `nmap_horizontal` | 0,000 `NDR-ML-SCAN-001` |
| D3 | brute (2 thành phần) | 2/2 `success_after_fail` | 0,000 `NDR-ML-BRUTE-001` |
| D5 | beacon `suspicion`/`confirmed` | 4/4 `beacon_https` | 0,000 `NDR-ML-BEACON-001` |
| D6 | lateral (2 thành phần) | 3/4 `smb_valid_account` | 0,000 `NDR-ML-LATERAL-001` (không có alert benign) |
| D7 | DNS (2 thành phần) | 4/4 `dns_slow` | 0,268 `NDR-ML-DNS-001` |

- Số authoritative nằm trong `data/lab-v3/eval/eval.json` và `eval-matched.json`; audit trong `docs/ai-ml-ndr/audits/lab-v3.md`. Số liệu public (`models-public/`, §12.1) chỉ để so sánh, không triển khai.
- Trên `configs/lab-splits.json` v0 (lịch sử), `ndr lab-train` skip cả 5 detector vì thiếu benign calibration window ở ngân sách production; D4/D6 chưa có split lab.
- Synthetic test xanh, xác nhận pipeline/hợp đồng, không phải kết quả lab.
- Tiêu chí trên VMware (recall evasive > script Zeek ở cùng FP/ngày, FP ≤ F sau recalibrate, độ trễ, probe ≤ 0,75) chỉ báo cáo sau khi teammate chạy benign ≥ 3 ngày + ngày tấn công; hiện chưa có benign VMware nên probe chưa đo. Trên PVE, D5/D6 tạm giữ LightGBM, D2/D3/D7 lùi baseline, D1 giữ `anomaly_iforest` (chi tiết §5 của audit).

## 13. Runtime và CLI

### 13.1. Synthetic demo

```bash
uv run ndr prelab-demo --workdir /tmp/prelab --seed 42
```

### 13.2. Dataset preparation

```bash
uv run ndr dataset-prep \
  --root data/datasets \
  --out data/runs-v3 \
  --zeek scripts/zeek-docker
```

QC từng run và từng nguồn (rows/log, tỷ lệ timestamp phân biệt, dòng trùng khít, tỷ lệ DNS request/response tách uid, coverage window 300 s + gap nội bộ):

```bash
uv run ndr dataset-qc --runs data/runs-v3 --json data/runs-v3/qc.json
```

Run CIC benign là pool gồm toàn bộ block sạch (tối thiểu 4) dùng chung cho D1/D3/D4/D5/D7 — 8 block Monday (toàn BENIGN) + 4 block Tuesday — run ID theo thời gian nên train/calibration/report trải đều sáng/chiều; attack lấy cả khoảng tấn công ± 5 phút. Block benign loại mọi nhãn attack trong CSV của ngày (kể cả DDoS Friday). Coverage = tỷ lệ window 300 s có ≥ 1 event, kèm `max_gap_seconds` (benign bị cờ nếu gap > 900 s); nguồn chấm theo `(source, variant)` để cờ attack không loại benign cùng dataset; ngưỡng QC: `distinct_ts < 0.5`, dòng trùng `> 0.01`, DNS split `> 0.2`, coverage `< 0.8`; nguồn vi phạm bị loại khỏi vai trò benign (ghi trong báo cáo), không dùng ngầm.

### 13.3. Training

Dataset-first:

```bash
uv run ndr dataset-train \
  --runs data/runs \
  --models models-public
```

Lab, từ split manifest:

```bash
uv run ndr lab-train --runs data/lab --splits configs/lab-splits.json --out models-lab
uv run ndr lab-eval --runs data/lab --splits configs/lab-splits.json --models models-lab --workdir data/lab/eval
```

### 13.4. Inference

```bash
uv run ndr infer \
  --raw /opt/zeek/logs/current \
  --models models \
  --workdir /tmp/ndr-infer \
  --window-minutes 10
```

`infer` chỉ score các detector có model dir dưới `--models`; detector thiếu model được ghi trong `summary.json` → `missing_detectors` và không sinh detection file (lab-train có thể chỉ train 5 detector). Với `--raw`, lần chạy đọc lookback `[slice_end − 22200 s, slice_end]` = horizon long-window 6 h + slice emit 10 phút, nên window confirmed đầu tiên kết thúc trong slice vẫn có đủ 3600 s dữ liệu và đủ 6 h lịch sử cho feature long-window; chỉ emit detection có `window.end` trong slice 10 phút `(slice_end − 600 s, slice_end]` để cron không lặp window. `--window-start/--window-end` phải cách nhau đúng `--window-minutes` và cả hai align 600 s.

Hoặc:

```bash
uv run ndr infer \
  --runs data/runs/d7 \
  --models models \
  --workdir /tmp/ndr-infer
```

### 13.5. ELK export

```bash
uv run ndr elk-export \
  --alerts data/lab/eval/alerts.jsonl \
  --index ndr-alerts
```

Env:

```text
NDR_ES_URL
NDR_ES_API_KEY hoặc NDR_ES_USER/NDR_ES_PASSWORD
NDR_ES_CA_CERT
```

---

## 14. Docker deployment

Artifact:

```text
Dockerfile
.dockerignore
deploy/run-infer.sh
deploy/ndr.env.example
deploy/ndr-infer.cron
```

Build:

```bash
docker build -t ndr-ml:v2 .
docker save ndr-ml:v2 | gzip > dist/ndr-ml-v2.tar.gz
```

Image chỉ chứa code; model do `ndr lab-train` sinh và được mount vào `/models` lúc chạy. Model mount có thể thiếu D4/D6: `infer` score các detector hiện có và ghi phần thiếu vào `missing_detectors`, không fail toàn bộ cron.

Deploy script chạy mỗi 10 phút:

```cron
*/10 * * * * ndr /opt/ndr/run-infer.sh
```

`run-infer.sh`:

```text
rsync Zeek current
→ docker run ndr infer --raw
→ export ELK
```

Chưa chạy trên ML VM thật vì thiếu `ML_HOST`, ELK credentials/CA.

---

## 15. Test

```text
uv run pytest -q => pass
```

Test bao gồm:

- contracts;
- parser Zeek;
- feature;
- train/score;
- calibration/p-value và split manifest;
- evaluation theo run;
- risk;
- LLM guardrail;
- response;
- lab adapter;
- dataset adapter;
- runtime infer;
- Docker-independent integration.

---

## 16. Trạng thái hiện tại

| Hạng mục | Trạng thái |
|---|---|
| D1–D7 model | Đã train trên corpus lab-v3 9 ngày (6/6 detector, 949 run); eval 5 nhánh + matched trong `data/lab-v3/eval/` (§12.2); D1 iforest, D5/D6 tạm giữ LightGBM, D2/D3/D7 lùi baseline, probe VMware chưa đo |
| Stream worker | `ndr stream` + compose/runbook; chưa chạy trên VMware |
| Synthetic demo | Test pipeline xanh |
| Public baseline | Chỉ feature dev/robustness |
| Docker inference | Build được, code-only |
| ELK export | Có code, chưa target test |
| D9 LLM | Mock + remote client |
| Response | Simulator |
| Production | Chưa |

Artifact model/data không commit: `data/`, `models/`, `models-lab/`, `models-lab-v3/`, `artifacts/smoke/`.

---

## 17. Production còn thiếu gì?

1. Benign PVE ≥ 7 ngày, attack chồng benign (§6.2 của 09).
2. Calibration threshold trên target.
3. D2 dense scan/real scan labels.
4. D3 benign auth thật hoặc threshold target.
5. D4 cùng domain benign/attack + threshold.
6. D5 real beacon PCAP; CIC Bot không đủ.
7. D6 real SMB hoặc chấp nhận synthetic.
8. ELK credentials/CA.
9. Shadow mode + feedback.
10. Drift/retrain/rollback.

Không có benign target thì không thể production.

---

## 18. Handoff checklist

```text
[ ] uv run pytest -q
[ ] uv run ndr prelab-demo --workdir /tmp/prelab --seed 42
[ ] uv run ndr lab-train --runs data/lab --splits configs/lab-splits.json --out models-lab
[ ] uv run ndr lab-eval --runs data/lab --splits configs/lab-splits.json --models models-lab --workdir data/lab/eval
[ ] docker build -t ndr-ml:v2 .
[ ] docker run --rm ndr-ml:v2 --help
[ ] không bật cron nếu chưa calibrate target
[ ] không auto-block
[ ] không commit data/models/artifacts
```

---

## 19. Câu chốt cho người mới

> Đồ án này không thay thế NDR rule-based. Nó bổ sung ML để bắt biến thể, D8 để ưu tiên, D9 để giải thích, response simulator để đề xuất. Synthetic chỉ kiểm chứng pipeline; public chỉ dùng feature/robustness; số liệu v2 chỉ có sau benign PVE ≥ 7 ngày và `lab-eval` trên Report.


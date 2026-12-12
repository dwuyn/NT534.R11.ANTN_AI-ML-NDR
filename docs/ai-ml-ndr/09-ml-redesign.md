# Thiết kế lại lớp ML (v2)

> Cập nhật: 2026-12-10 · Trạng thái: **đã duyệt**  
> Thay thế trong [`02-system-design.md`](./02-system-design.md): §2.3–2.4 (phần bus/feature store), §5.4, §6.1–6.12, §7.2 (công thức `base`), §10.2–10.6.  
> Thay thế trong [`03-implementation-plan.md`](./03-implementation-plan.md): §5.4 (split), §10.2 (cách tính metric).  
> Các phần còn lại của 02/03 (contract Zeek, MITRE, response guardrail, LLM, bảo mật) giữ nguyên.  
> Trạng thái triển khai: core v2 đã có `ndr lab-train`/`ndr lab-eval` và split manifest `configs/lab-splits.json` v0 — split v0 chỉ để smoke pipeline (benign laptop vs attack PVE, D3 lấy từ CIC), chưa dùng để báo cáo. D4 heuristic và D6 rule chuỗi + graph novelty (§5.1, §5.5) là thiết kế mục tiêu cho Plan 2; code hiện tại của D4/D6 vẫn là LightGBM.

---

## 1. Vì sao phải sửa

Bằng chứng từ artifact hiện tại (`models-lab/`, `models/`, `data/lab/`):

| # | Vấn đề | Bằng chứng | Hệ quả |
|---|---|---|---|
| P1 | Benign và attack khác môi trường | Benign = laptop nhà (`192.168.1.67`, IPv6); attack = pcap PVE chỉ chứa `10.77.0.20 → 10.77.0.30` | Model tách theo môi trường/IP, không theo hành vi; "6/6, 0 FP" không chứng minh gì |
| P2 | Quá ít mẫu dương | D5 lab `positive_windows: 4`; synthetic test 1 benign + 2 attack run | LightGBM 300 cây không học được; metric 1.00 là nhiễu |
| P3 | Isotonic suy biến | Calibrator D5 lab `X=[0,1,1]→y=[0,0,1]`; D7 `proba ≥ 1e-4 → 1.0` | Score thành 0/1; D8 `risk = 100·score` mất thứ tự ưu tiên |
| P4 | Ngưỡng D1 dính trần clip | `train.py` clip p1–p99.9 về [0,1], quantile 0.99968 → threshold = 1.0 | Mọi điểm > p99.9 bằng nhau; không phân biệt mức bất thường |
| P5 | FP/ngày tính sai | `windows_per_day = 86400/window × n_entities` | D1: giả định 30.8k window/ngày, thực tế ~1.1k; quantile và `test_fp_per_day` sai |
| P6 | Ngưỡng chọn trên tập báo cáo | `lab_threshold_reason: selected from lab benign/attack score separation`, `lab_eval` trên cùng dữ liệu | Leakage; số liệu lạc quan |
| P7 | Window tumbling, beacon 600s | `group_host_pair_windows` cắt cứng; `BEACON_MIN_EVENTS=6` | Tấn công vắt qua biên bị chia đôi; beacon chu kỳ > 100 s không bao giờ đủ 6 event |
| P8 | Không tái lập | `train_lab_models.py`, `build_attack_dataset.py` không có trong repo | Không ai train lại được `models-lab/` |
| P9 | Hạ tầng thiết kế quá lớn | 02 §2.4: Kafka/Redis, online store, MinIO, MLflow, FastAPI; code thực tế là batch cron | Tài liệu và hệ thống lệch nhau; tốn công không tạo giá trị cho đồ án |

**Kết luận:** thuật toán không phải nút thắt. Nút thắt là **ngữ nghĩa score, cách chọn ngưỡng, dữ liệu cùng môi trường và giao thức đánh giá**.

## 2. Mục tiêu và phi mục tiêu

**Mục tiêu**

1. Mỗi detector xuất một score có nghĩa vận hành: "benign trong môi trường này vượt mức này bao nhiêu lần/ngày".
2. Ngưỡng chọn theo ngân sách FP/ngày trên **benign cùng môi trường**, trên tập tách biệt với tập báo cáo.
3. Chỉ dùng supervised khi đủ dữ liệu; mặc định dùng scorer heuristic minh bạch + anomaly.
4. Đánh giá theo run/biến thể, FP/ngày theo thời gian quan sát thật, có baseline rule/heuristic để so sánh.
5. Toàn bộ train/eval chạy được bằng CLI trong repo từ manifest đã commit.

**Phi mục tiêu (giai đoạn này)**

- Streaming thật (Kafka/Redis), online feature store, MLflow, FastAPI.
- Deep learning, GNN, KitNET.
- Auto-block.
- Beacon chu kỳ > 5 phút (ghi là hạn chế, xem §5.3).

## 3. Kiến trúc v2

```mermaid
flowchart LR
  Z[Zeek JSON trên sensor] -->|rsync/Filebeat file output| L[(Log dir trên ML VM)]
  L --> B[ndr infer — cron mỗi 60 s, lookback = window lớn nhất]
  B --> F[Sliding window + feature]
  F --> S[Scorer: heuristic / iforest / lgbm]
  S --> C[Benign-percentile calibrator]
  C --> DET[DetectionEvent + rarity]
  DET --> D8[D8 risk fusion]
  D8 --> ES[(Elasticsearch ndr-alerts)]
  D8 --> D9[D9 LLM triage]
  D8 --> RESP[Response simulator]
```

| Quyết định | v1 (02) | v2 | Lý do |
|---|---|---|---|
| Vận chuyển | Filebeat → Redis/Kafka | Zeek JSON → thư mục trên ML VM (rsync hoặc Filebeat file output) | Đúng với `runtime.py`/`deploy/run-infer.sh` đang có; đủ cho lưu lượng lab |
| Xử lý | Feature worker stateful + online store | Micro-batch: mỗi lần chạy đọc lại `lookback` log | Không có state để hỏng; replay = chạy lại cùng input |
| Registry | MLflow | Thư mục model + `MANIFEST.json` + `SHA256SUMS` (đã có) + split manifest | Đủ để tái lập và audit |
| Latency | < 15–60 s | MTTD ≤ thời gian cần đủ bằng chứng + 60 s | Cron 60 s; giới hạn thật là window, không phải bus |

Kafka/MLflow vẫn là hướng production ở 02 §9.5; không triển khai trong đồ án.

## 4. Ngữ nghĩa score và ngưỡng (thay 02 §6.12)

### 4.1 Scorer

Mỗi detector có một hàm `raw_score(snapshot) -> float` (càng lớn càng đáng ngờ). Ba loại:

| Loại | Dùng khi | Raw score |
|---|---|---|
| `heuristic` | Mặc định | Công thức minh bạch trên feature (xem §5) |
| `iforest` | Phát hiện lệch baseline | `-decision_function` (không clip, không min-max) |
| `lgbm` | Chỉ khi qua gate §4.4 | log-odds của LightGBM (`raw_score=True`), không isotonic |

Bỏ hoàn toàn: `IsotonicRegression`, `ensure_above_benign`, min-max clip p1–p99.9 (`normalize_anomaly`).

### 4.2 Benign-percentile calibrator

Lưu `B` = mảng raw score đã sắp xếp của **tập calibration benign** (cùng môi trường, khác thời gian với train và report), cùng `T_cal` = số ngày quan sát của tập đó (từ `start_ts/end_ts` của run).

Với raw score `s`:

```text
k        = #{b ∈ B : b ≥ s}
p        = (k + 1) / (|B| + 1)            # conformal p-value, không bao giờ = 0
W_day    = |B| / T_cal                    # số window benign thực tế mỗi ngày
efp_day  = p × W_day                      # "benign vượt mức này ~efp lần/ngày"
score    = 1 − p                          # DetectionEvent.score, ∈ [0, 1)
```

Ngưỡng theo ngân sách `F` FP/ngày cho từng detector:

```text
alpha     = min(F / W_day, alpha_max)     # alpha_max = 0.01: luôn ít nhất top 1%
threshold = 1 − alpha
is_alert  = score ≥ threshold  AND  guard_rule(snapshot)
```

- `guard_rule` là điều kiện tối thiểu có nghĩa nghiệp vụ (ví dụ D3 `auth_fail_count ≥ 5`), tránh alert chỉ vì detector có quá ít window benign.
- Độ phân giải: cần `|B| ≥ max(2, m)/alpha`, với `m` là số thành phần Bonferroni (§4.3). Khi `F/W_day < alpha_max`, suy ra calibration benign cần ≥ `max(2, m)/F` ngày window. Ví dụ D1 (m=1) với `W_day ≈ 1100`, `F = 5` → `alpha ≈ 0.0045` → cần ≥ 440 window benign, tức chưa tới nửa ngày. D5 (m=3, F=1) cần `|B| ≥ 3/alpha` → đúng 3 ngày window benign. Train phải báo lỗi nếu `|B| < max(2, m)/alpha`.
- `k = 0` (vượt mọi benign đã thấy) thêm reason `beyond_benign_range`.
- `ndr recalibrate` chỉ refit calibrator trên benign của mạng đích (cùng feature set), giữ nguyên scorer. Với D2 nó cũng dựng lại `baseline.json`: profile first-contact/θ0 và tập đích đã biết lấy từ một phần ba run benign đích đầu (theo `run_id`), calibration trên phần còn lại để novelty/TRW out-of-sample; cần **≥ 2 run benign đích**. Với D5 nó dựng lại `popularity.json` (allowlist fanout) từ benign đích để thay baseline public.

### 4.3 Kết hợp nhiều thành phần

Detector có nhiều scorer (ví dụ D5 = heuristic + iforest + novelty, `m = 3`) calibrate **từng thành phần** rồi gộp:

```text
p = min(1, m × min_i p_i)     # Bonferroni, m = số thành phần
```

Bỏ trọng số cố định `0.7 × supervised + 0.3 × anomaly`.

### 4.4 Gate cho supervised

Chỉ bật `lgbm` cho một detector khi dữ liệu train có:

- ≥ 10 attack run, ≥ 3 biến thể, ≥ 30 window dương, đến từ **≥ 2 nguồn độc lập** (ví dụ lab + 1 public, hoặc 2 public);
- benign chứa hard negative của kịch bản đó (§6.2);
- nếu có dữ liệu public: feature set qua kiểm tra §6.4.

Khi bật, lgbm phải thắng `heuristic` trong leave-one-run-out trên Train + Calibration: tại cùng ngân sách FP, phát hiện thêm ≥ 1 attack run và không tăng FP/ngày. Không thắng → giữ heuristic. Quyết định này không dùng tập Report. `params` LightGBM giảm theo cỡ dữ liệu: `n_estimators ≤ 100`, `num_leaves ≤ 8`, `min_child_samples ≥ 5`.

### 4.5 Contract

`DetectionEvent` thêm trường tùy chọn (additive, giữ `schema_version 1.0`):

```json
"rarity": {"p_value": 0.0009, "expected_fp_per_day": 0.98, "beyond_benign_range": false}
```

`ModelMetadata` thêm: `scorer`, `calibration = {"n_benign", "days", "windows_per_day", "fp_budget_per_day", "alpha"}`; mảng `B` lưu `calibration.npy` cạnh model.

## 5. Detector (thay 02 §6.2–6.8, §5.4)

### 5.1 Window

Chuyển từ tumbling sang **sliding**: window `W`, bước `H`. Snapshot lặp lại giữa các window chồng nhau được D8 dedup theo `(rule, entity)` trong 30 phút (đã có).

| ID | Entity | W / H | Min events | Scorer mặc định | Guard rule |
|---|---|---|---|---|---|
| D1 | host | 5m / 1m | 1 | iforest | — (chỉ corroboration) |
| D2 | src | 5m / 1m | 10 conn | heuristic | `unique_dst_ports ≥ 10` hoặc `unique_dst_hosts ≥ 10` |
| D3 | (src, service) | 5m / 1m | 5 auth | heuristic | `auth_fail_count ≥ 5` |
| D4 | file/HTTP txn | per transaction | 1 | heuristic | file thực thi/script/archive |
| D5 | (src, dst, port) | 15m / 5m (suspicion), 1h / 5m (confirmed) | 8 conn | heuristic + iforest + novelty | `conn_count ≥ 8` |
| D6 | src | 10m / 1m | 3 SMB/DCE | rule chuỗi + heuristic | có `ADMIN$`/`C$` write hoặc `svcctl/atsvc` |
| D7 | (src, registered domain) | 5m / 1m | 10 query | lgbm lexical (public) + heuristic | `unique_subdomains ≥ 10` |

`lookback` của `ndr infer` = horizon long-window 6 h + slice emit (600 s) = 22200 s: window confirmed đầu tiên kết thúc trong slice vẫn có đủ dữ liệu và đủ lịch sử cho feature long-window.

### 5.2 D2 scan, D3 brute — heuristic

```text
D2 raw = log1p(scan_unique_ports) + log1p(scan_unique_hosts)
       + 2 × scan_failed_ratio + 1 × scan_syn_ratio + 1 × scan_new_host_ratio
D3 raw = log1p(auth_fail_count) + 2 × auth_fail_ratio
       + 1 × (auth_interval_cv < 0.3) + 2 × auth_success_after_fail
```

Trọng số là điểm khởi đầu, cố định trong code, ghi vào model card; không fit trên tập report. Giải thích = đóng góp từng số hạng (thay SHAP).

### 5.3 D5 beacon — heuristic kiểu RITA + iforest + novelty đích

Raw score heuristic trên chuỗi khoảng thời gian `Δt` và kích thước `bytes` của một host pair trong window:

```text
ts_skew   = 1 − |Bowley skew(Δt)|
ts_madm   = 1 − min(1, MAD(Δt) / median(Δt))
span      = last_ts − first_ts
ts_conn   = min(1, span / median(Δt)) × min(1, span / (W − median(Δt)))
size      = orig_bytes + resp_bytes
ds_skew   = 1 − |Bowley skew(size)|
ds_madm   = 1 − min(1, MAD(size) / 32)
ds_small  = 1 − min(1, median(size) / 65535)            # check-in nhỏ vs backup lớn
raw = (ts_skew + ts_madm + ts_conn) / 3 × 0.7
    + (ds_skew + ds_madm + ds_small) / 3 × 0.3
```

`ts_conn` tính theo độ phủ window (burst ngắn đầu window không được điểm đầy đủ); `ds_*` dùng kích thước
kết nối cả hai chiều theo công thức RITA ba số hạng.

- Ba thành phần: heuristic RITA ở trên; iforest train trên benign cùng môi trường với feature hiện có (`dst_rarity`, `acf_peak`, ...); và novelty đích `dst_rarity + host_pair_novelty_ratio`.
- Calibrate riêng từng thành phần theo §4.2 rồi gộp Bonferroni `m = 3` theo §4.3, ở cả hai mức.
- Vì sao có novelty đích: C2 jitter không "đều" hơn dịch vụ benign định kỳ nên heuristic regularity không tách được; iforest cũng không xếp hạng nổi đích hiếm hơn toàn bộ dải benign (beyond-range). Novelty đích bù đúng phần đó.
- Hai mức: window 15m → `suspicion`; window 1h → `confirmed`.
- Allowlist hard negative: NTP, update, monitoring scrape (giảm risk ở D8, không xóa detection).
- **Hạn chế:** chu kỳ > 450 s (< 8 conn/1h) không bắt; cần window 6h–24h, để giai đoạn sau.

### 5.4 D7 DNS — giữ lgbm lexical

Feature lexical (entropy, độ dài, tỷ lệ ký tự) chuyển giao tốt giữa môi trường, và đã có dữ liệu public đủ lớn (GraphTunnel + CIC benign). Giữ lgbm train trên public, nhưng:

- bỏ isotonic; raw = log-odds;
- vì train trên public nên phải qua §6.4 (`query_count`, `query_rate`, `answer_count_mean`, `ttl_mean` rank-normalize theo nguồn);
- calibrate §4.2 trên benign DNS **của lab**;
- gộp với heuristic `log1p(unique_subdomains) × mean_entropy` theo §4.3;
- đánh giá `unknownTunnel` (17 run) và `wildcard` (13 run) như tập robustness/hard-negative, không train.

### 5.5 D1, D4, D6

- **D1:** iforest per-host, raw = `-decision_function`, calibrate §4.2. Chỉ cộng điểm corroboration ở D8, không làm `base`.
- **D4:** heuristic `host_rarity + user_agent_rarity + file_ext_executable/script + content_type_mismatch + first_seen_file`, intel match qua D8 bonus. Supervised hoãn tới khi có lab malware.
- **D6:** rule chuỗi `SMB write ADMIN$/C$ → svcctl CreateService/atsvc` trong 10 phút + heuristic graph novelty. Supervised hoãn tới khi có Windows victim.

## 6. Dữ liệu

### 6.1 Nguyên tắc

1. **Ngưỡng và mọi con số FP/ngày chỉ lấy từ benign của môi trường mục tiêu.** Không có ngoại lệ.
2. **Attack phải chạy chồng lên benign cùng môi trường:** host bị khai thác cũng là host đang có traffic benign; không dùng pcap chỉ chứa attack.
3. **Feature không mã hóa danh tính IP/subnet.** Novelty/rarity tính so với baseline của chính môi trường đó, từ dữ liệu *trước* thời điểm window.
4. Public dataset được dùng cho: phát triển feature, **train scorer hành vi** (chỉ khi qua §6.4), hard negative, robustness test với biến thể lạ. Không dùng để chọn ngưỡng hay báo cáo FP/ngày.

### 6.2 Nguồn chính — PVE lab (target)

Topology có sẵn: CT 200 `ndr-victim 10.77.0.10`, CT 201 `ndr-attacker 10.77.0.20`, CT 202 `ndr-service 10.77.0.30`. Bổ sung:

| Hạng mục | Yêu cầu |
|---|---|
| Benign | Chạy liên tục **≥ 7 ngày** trên cả 3 CT (kể cả attacker: duyệt web, apt, DNS) để attacker không phải "host mới" |
| Hard negative | NTP, `apt update` định kỳ, monitoring scrape 15–60 s, backup `rsync` qua SSH ban đêm, admin SSH thỉnh thoảng gõ sai mật khẩu, nmap/ping monitoring hợp lệ, DNS tới CDN |
| Windows victim | 1 VM Windows Server eval cho D6 (SMB/DCE-RPC) |
| Attack | Mỗi kịch bản ≥ 10 run, ≥ 3 biến thể, tham số ngẫu nhiên; implant chạy **trên CT 200** (host có benign) |
| Nhãn | `run.json` thêm `attacker_ip`, `victim_ip`, `start_ts/end_ts`; window = 1 nếu entity khớp cặp tấn công và chồng lấn thời gian; cùng attacker IP nhưng khác đích trong lúc chạy → loại khỏi metric |

Công cụ attack đề xuất:

| ID | Biến thể |
|---|---|
| D2 | nmap `-sS` nhanh, `-T1/-T2` chậm, horizontal 1 port nhiều host, masscan rate thấp |
| D3 | hydra/medusa/ncrack SSH & FTP, spray nhiều host, slow 1 attempt/30 s, success-after-fail |
| D5 | Sliver/Mythic/Havoc (HTTP/HTTPS) với sleep 5–300 s, jitter 0–50 %; script beacon tự viết |
| D6 | impacket `psexec`, `smbexec`, `wmiexec`, `atexec` |
| D7 | iodine, dnscat2, dns2tcp; exfil chậm 1 query/10 s |

Lịch: benign chạy liên tục ≥ 7 ngày; train ngày 1–2, calibration ngày 3–5, report ngày 6–7. D5 (F = 1, m = 3) cần `|B| ≥ 3/alpha = 3·W_day/F` window benign, tức 3 ngày calibration mới đủ độ phân giải. D4/D6 khi vào phạm vi lab (F = 0.5, m = 1) cần ≥ 4 ngày calibration (`max(2,1)/0.5`). Attack train (nếu supervised) chạy trong ngày 1–2; attack cho report chỉ chạy trong ngày 6–7.

### 6.3 Nguồn phụ — public

| Detector | Dataset (môi trường) | Định dạng | Vai trò | QC / lưu ý |
|---|---|---|---|---|
| D1 | [CIC-IDS-2017](https://www.unb.ca/cic/datasets/ids-2017.html) benign, [IoT-23](https://www.stratosphereips.org/datasets-iot23) benign, [UWF-ZeekData24](https://datasets.uwf.edu/data/UWF-ZeekData24/csv/) | Zeek conn | Train/calibration; report = CTU-13 attack, UWF report benign | QC pass trừ nguồn ghi trong `audits/D1.md`; probe fail → corroboration-only |
| D2 | CIC-IDS-2017 benign, IoT-23 (scan), UWF | Zeek conn | Train/calibration; report = IoT-23 scan 48/49 | Nhãn `PartOfAHorizontalPortScan`; scan thưa trên UWF |
| D3 | CIC-IDS-2017 benign + Tuesday Patator, [CSE-CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html) SSH brute | Zeek `ssh`/`ftp` | Report = SSH/FTP Patator held-out; benign CIC | Nhãn gốc có lỗi, dùng bản sửa của [Engelen et al. 2021](https://intrusion-detection.distrinet-research.be/WTMC2021/); benign 0 failed auth → calibration suy biến, guard-limited |
| D4 | [Malware-Traffic-Analysis](https://malware-traffic-analysis.net/), CTU-13 downloads, CIC benign | PCAP → Zeek | Report = 32 run held-out; benign CIC block 10–12 + Friday | Chứa malware thật, chỉ replay pcaps trong VM cô lập |
| D5 | IoT-23, CTU-13, CIC Bot (ARES) | Zeek conn | Train/history; report = CIC benign 10–12 + 20 attack held-out | Heartbeat IoT ≠ implant Windows; CIC bot không beacon đều |
| D6 | [OTRF Security-Datasets APT29](https://github.com/OTRF/Security-Datasets/tree/master/datasets/compound/apt29) lateral, CIC benign | PCAP + Zeek `smb_mapping`/`smb_files`/`dce_rpc` | Attack dev/report held-out; benign CIC | OTRF không nhãn, tự gán theo timeline; benign CIC không có chain admin → FP guard-limited |
| D7 | [GraphTunnel](https://github.com/ggyggy666/DNS-Tunnel-Datasets), CIC benign, [dns-tunnel-2023](https://www.stratosphereips.org/datasets) (university-2016) | Zeek `dns` | Train/calibration CIC; report = tunnel 9 tool + university benign | GraphTunnel normal fail QC; `wildcard` chỉ hard negative; university là môi trường thứ hai |

Bổ sung so với bản trước: IoT-23/CTU-13 (D1/D5 attack; CTU-13 download cũng vào
D4 train/report), CSE-CIC-IDS2018 (D3 attack), dns-tunnel-2023 (D7 môi trường thứ hai;
benign conn của nó cũng vào report D1/D2), OTRF lateral (D6), và các block benign
CIC-IDS-2017 tách theo thời gian. `CIC-Bell-DNS-EXF-2021` vẫn bị chặn truy cập nên không dùng. D3 có model public nhưng calibration suy biến (benign CIC không có failed auth): model chỉ dùng như guard heuristic, threshold triển khai vẫn phải lấy từ benign môi trường đích.

### 6.4 Học hành vi từ public, không học vẹt môi trường

Bỏ IP chưa đủ. Model vẫn học vẹt qua **biến proxy của môi trường**: thang đo tuyệt đối (bytes, rate, số host), port cụ thể, rarity tính trên toàn dataset, giờ trong ngày, hay công cụ cố định của dataset (attack trong CIC-IDS-2017 chủ yếu phát ra từ cùng một máy Kali). Ví dụ [GTAE-IDS](https://doi.org/10.1109/TIFS.2025.3557741) bỏ IP/port/MAC/payload nhưng vẫn giữ 25 byte header gồm TTL, IP ID, TCP window, seq/ack, vốn phụ thuộc hệ điều hành và topology.

Quy tắc feature cho mọi scorer có dữ liệu public trong tập train (scorer chỉ train trên lab không bị ràng buộc này):

| Cấm | Thay bằng |
|---|---|
| IP, subnet, MAC, hostname, ASN, số port làm biến số | Đếm/tỷ lệ: `unique_dst_ports`, `failed_ratio`; service chỉ dùng làm điều kiện lọc (D3 chỉ xét ssh/ftp) |
| Giá trị tuyệt đối phụ thuộc băng thông/quy mô mạng | Phân vị của giá trị đó trong **benign của chính nguồn** (rank-normalize theo từng dataset) |
| Rarity/novelty tính trên toàn bộ corpus | Rarity so với lịch sử **của chính entity/nguồn đó**, chỉ dùng dữ liệu trước window |
| Timestamp tuyệt đối, giờ trong ngày | Thống kê khoảng thời gian (`Δt` CV, MAD, skew) |

Ba kiểm tra bắt buộc trước khi dùng scorer train từ public:

1. **Environment probe:** train một classifier dự đoán *nguồn dataset* từ feature của window benign. Báo cáo ROC-AUC (group k-fold theo run). AUC > 0.75 → feature set còn mã hóa môi trường; xem SHAP của probe, biến đổi hoặc bỏ feature dẫn đầu, lặp lại.
2. **Leave-one-source-out:** train trên mọi nguồn trừ một, test ranking (PR-AUC, recall tại FP ngân sách) trên nguồn bị giữ lại; lặp lại cho từng nguồn. Lab PVE luôn là một nguồn được giữ lại.
3. **So với heuristic:** trên mỗi nguồn giữ lại, scorer học phải hơn heuristic §5 cùng detector; nếu không, dùng heuristic.

Qua đủ 3 kiểm tra thì scorer học từ public được dùng; ngưỡng vẫn calibrate trên benign lab theo §4.2.

**Trạng thái public (2026-12-11):** đủ 7 config `configs/public/D1..D7.json` và artifact `models-public/` (scorer, calibration public, `public-eval.json`, card, manifest). Kết quả §6.4: D1 iforest fail probe (0.987) → chỉ corroboration; D2/D3/D4/D5/D6/D7 dùng heuristic vì probe fail hoặc probe/LOSO không khả dụng (chi tiết và bảng audit trong `docs/ai-ml-ndr/audits/D*.md`, tổng hợp trong `10-public-models.md`). Mọi ngưỡng vẫn là public-calibrated và phải `ndr recalibrate` trên benign mạng đích.

**Giai đoạn lab-v3 (từ 2026-12-12):** ba kiểm tra ở trên được **thay** bằng điều kiện giữ LightGBM tại [spec 2026-12-12 §5.4](../superpowers/specs/2026-12-12-ml-lab-streaming-design.md#54-điều-kiện-giữ-lightgbm): model học trên lab PVE, chỉ giữ thành phần có giám sát khi probe PVE↔VMware ≤ 0.75, thắng baseline ở cùng FP/ngày trên biến thể né ngưỡng, và ablation bỏ feature lưu lượng không làm mất lợi thế. Heuristic và scorer public chỉ còn baseline/feature; thiết kế và kết quả: [`11-lab-ml.md`](./11-lab-ml.md).

## 7. Giao thức đánh giá (thay 03 §5.4, §10.2)

### 7.1 Ba tập tách biệt

| Tập | Nội dung | Dùng để |
|---|---|---|
| Train | Benign ngày 1–2 (+ attack train nếu supervised) | Fit iforest/lgbm, baseline rarity |
| Calibration | Benign ngày 3–5 | Mảng `B`, `W_day`, threshold |
| Report | Benign ngày 6–7 + attack chạy trong ngày 6–7 | **Chỉ** báo cáo; không chỉnh gì dựa trên tập này |

Chỉnh tham số heuristic/guard rule chỉ dựa vào Train + Calibration. Mỗi lần sửa sau khi đã nhìn Report phải ghi lại và báo cáo lại trên một Report mới.

Với corpus synthetic/public, `ordered_split` chia benign theo `variant`: mỗi họ benign nhận train/calibration/report riêng để mọi họ xuất hiện ở cả train lẫn calibration; attack giữ split nửa/rest.

Supervised (nếu qua gate): chọn hyperparameter bằng leave-one-run-out trên Train, nhóm theo run.

### 7.2 Metric

| Metric | Cách tính |
|---|---|
| Recall theo run | Run phát hiện = có ≥ 1 alert chồng lấn `[start_ts, end_ts]` trên đúng entity; báo theo biến thể |
| FP/ngày (detector) | `#window benign is_alert` / số ngày quan sát của Report |
| FP/ngày (alert) | `#AlertEvent benign sau D8 dedup` / số ngày quan sát — **con số chính** |
| MTTD | `first alert ts − run start_ts` |
| PR-AUC | Mức window, chỉ báo cáo phụ |
| CI 95% | Wilson cho recall; Poisson cho FP/ngày |

Bỏ hoàn toàn công thức `86400 / window × n_entities`.

### 7.3 So sánh bắt buộc

Mỗi bảng kết quả có 3 dòng: **rule-only** (Zeek/Suricata hiện có) · **heuristic v2** · **ML** (nếu có). Đó là bằng chứng ML đóng góp gì.

### 7.4 Ngưỡng nghiệm thu đồ án

- Mỗi kịch bản trong phạm vi lab: recall theo run ≥ 0.8 với ≥ 10 run report.
- FP/ngày (alert) ≤ 5 tổng cộng trên Report benign.
- D5 và D7 có cải thiện so với rule-only (recall hoặc FP).

## 8. D8 risk (thay 02 §7.2 phần `base`)

```text
base = clamp(70 − 15 × log10(max(efp_day, 0.01)), 0, 100)
       # efp 10/ngày → 55 · 1/ngày → 70 · 0.1/ngày → 85 · ≤ 0.01/ngày → 100
risk = base(seed detection mạnh nhất)
     + 10 nếu D1 cùng host vượt ngưỡng trong 30 phút   # D1 không còn làm base
     + 10 intel · +10 asset critical · +10 detector agree · +5 kill chain
     − 10 allowlist · −10 historical FP > 0.5
```

Mức critical/high/medium/low giữ nguyên. Risk giờ mang nghĩa "hiếm cỡ nào so với benign của chính mạng này".

## 9. Tái lập

- `ndr lab-train --runs data/lab/runs --splits configs/lab-splits.json --out models-lab`: một lệnh train + calibrate cả 7 detector.
- `ndr lab-eval --splits configs/lab-splits.json` chỉ chạy trên tập Report.
- `configs/lab-splits.json` (commit vào git): danh sách run theo Train/Calibration/Report, sha256 từng `conn/dns/...jsonl`.
- `MANIFEST.json` ghi commit, sha256 split file, `scorer`, `calibration` của từng detector.
- Xóa model card cũ "Synthetic data only"; sinh card từ metadata thật.

## 10. Thay đổi code dự kiến

| Vùng | Thay đổi |
|---|---|
| `ndr/features/calibration.py` | Thay `ensure_above_benign` bằng `BenignCalibrator` (§4.2–4.3) |
| `ndr/features/windows.py` | Sliding window `(W, H)`; D5 hai mức 15m/1h |
| `ndr/*/train.py` | Bỏ isotonic, min-max clip, `windows_per_day` theo entity; scorer theo §5; gate §4.4 |
| `ndr/*/score.py` | Đọc `calibration.npy`, xuất `rarity` |
| `ndr/contracts.py` | `DetectionEvent.rarity`, `ModelMetadata.scorer/calibration` |
| `ndr/risk/engine.py` | `base` theo `efp_day`; D1 thành bonus |
| `ndr/lab.py`, `ndr/cli.py` | `lab-train`, `lab-eval --splits`, metric §7.2 |
| `ndr/features/source_norm.py`, `ndr/audit.py` | Rank-normalize theo nguồn; environment probe + leave-one-source-out (§6.4) |
| `tests/` | Test calibrator (p-value, độ phân giải, `alpha_max`), sliding window, D8 base; bỏ các assert recall 1.00/FP 0 trên synthetic |
| Synthetic | Giữ làm test pipeline/hợp đồng, không báo cáo như kết quả |

## 11. Câu hỏi còn mở

1. Có tạo được Windows VM trên PVE cho D6 không? Nếu không, D6 giữ synthetic và ghi rõ là không đánh giá.
2. Ngân sách FP/ngày từng detector (đề xuất: D2 1, D3 1, D5 1, D7 1, D4 0.5, D6 0.5; tổng ≤ 5).
3. Có chấp nhận hạn chế beacon chu kỳ > 450 s ở giai đoạn này không.

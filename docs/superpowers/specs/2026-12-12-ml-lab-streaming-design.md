# ML trên lab thật + stream worker cho NDR — thiết kế

Ngày: 2026-12-12. Trạng thái: chờ duyệt.

> Đặc tả lịch sử của lab-v3. Về feature và scoring ML, fallback, fusion/response, triage và nghiệm thu triển khai, áp dụng [đặc tả ba lớp mới](./2026-12-21-ndr-three-layer-design.md).

## 1. Bối cảnh và mục tiêu

NDR của teammate (repo `qth24/NDR`, lab VMware, LAN `192.168.217.0/24`) đã có lớp 0:
Suricata ET Open, intel Zeek và các script hành vi `detect-scan`, `detect-bruteforce`,
`detect-beacon`, `detect-dns-tunnel` với ngưỡng cố định, Kibana rule → `ndr-response` → pfSense.

Model public (`models-public/`, tài liệu [10](../../ai-ml-ndr/10-public-models.md)) cho thấy:
model học trên dữ liệu public nhận ra dataset thay vì tấn công, nên D2–D7 phải dùng
heuristic — trùng với lớp 0 của teammate. Thiết kế này làm lại lớp ML để nó thêm được
giá trị mà ngưỡng cố định không có:

1. Bắt biến thể né ngưỡng (beacon jitter/chu kỳ dài, brute force chậm, exfil chậm, scan chậm).
2. Học "bình thường" của từng mạng và đặt ngưỡng theo ngân sách FP/ngày.
3. Gộp ML + notice Zeek + alert Suricata thành risk để điều khiển response.

Quyết định đã chốt:

| Câu hỏi | Lựa chọn |
|---|---|
| Nguồn dữ liệu | Train/calibrate/audit trên **PVE**; kiểm chứng + triển khai trên **VMware** của teammate |
| Phạm vi | D1, D2, D3, D5, D6, D7 + D8; D6 có VM Windows trên PVE |
| Tích hợp | Streaming: Filebeat thứ hai → Redis → `ndr stream` worker → ES |
| Model | Kết hợp: LightGBM có giám sát (PVE) + Isolation Forest fit trên benign mạng đích, gộp p-value conformal |

Heuristic hiện có chỉ còn hai vai trò: baseline để so sánh và feature đầu vào. Không là detector.

## 2. Phạm vi

**Trong phạm vi:** lab PVE tự động (topology, benign, tấn công, nhãn, capture, QC); feature
cửa sổ dài + feature lớp 0; train/calibrate/audit/recalibrate; `ndr stream` worker; D8 gộp
tín hiệu; đánh giá PVE và VMware; gói bàn giao cho teammate.

**Ngoài phạm vi:** D4 (malware download, không có trong kịch bản teammate); học trọng số D8
(chưa có feedback analyst); sửa trực tiếp repo `qth24/NDR`; IPS inline; Kafka.

## 3. Kiến trúc

```mermaid
flowchart LR
  subgraph PVE["PVE 100.109.237.28"]
    GEN[benign profiles + attack runner] --> NET[vmbr1 LAN 10.77.0.0/24<br/>vmbr2 WAN 10.88.0.0/24]
    NET --> CAP[tcpdump vmbr1 → pcap xoay vòng]
    CAP --> RP[Replay Docker: Zeek 9.0.1 + Suricata 8<br/>+ script NDR của teammate]
    RP --> CORPUS[(data/lab-v3: log + run.json)]
    CORPUS --> TR[ndr lab-train / audit / lab-eval]
    TR --> ML[(models-lab)]
  end
  subgraph VMW["VMware của teammate"]
    S[Sensor .130] -->|Filebeat hiện có| ES[(Elasticsearch .131)]
    S -->|Filebeat thứ hai, disk queue| R[(Redis trên ML VM .133)]
    R --> W[ndr stream]
    ES -->|khởi động lại: 6 h log| W
    W -->|ndr-ml-detections / ndr-ml-alerts / ndr-ml-health| ES
    ES --> K[Kibana rule ndr-ml-*] --> RESP[ndr-response → pfSense]
  end
  ML -->|copy + ndr recalibrate trên benign VMware| W
```

Code tính feature dùng chung cho `ndr lab-train`, `ndr infer` và `ndr stream`.

## 4. Lab PVE

### 4.1 Topology

Trong thời gian thu dữ liệu tắt VM 300 `tracecat` và CT 101 `agents` (không xóa); bật lại khi xong.

| Mạng | Máy | Vai trò |
|---|---|---|
| vmbr1 LAN `10.77.0.0/24`, gateway host `.1`, được capture | CT 200 `ndr-victim` `.10` | SSH, vsftpd, Apache + DVWA (giống Ubuntu victim teammate); benign + đích |
| | CT `ndr-client1..3` `.11–.13` (mới) | Người dùng benign; nơi chạy implant và attacker LAN |
| | VM `ndr-win` `.40` (Windows Server eval, 4 GB) | SMB share, đích lateral, Windows Update/telemetry |
| | CT 202 `ndr-service` `.30` | Web nội bộ, monitoring (scrape), backup đích |
| vmbr2 WAN `10.88.0.0/24` (mới), route qua host | CT 201 `ndr-attacker` `10.88.0.20` | C2 server, DNS tunnel server (authoritative cho zone lab), attacker ngoài |

Mọi máy LAN ra Internet qua NAT của host. Firewall host: chặn mọi traffic từ `10.88.0.0/24`
ra Internet; công cụ tấn công chỉ nhắm vmbr1/vmbr2. DNS tunnel dùng zone lab được resolver
nội bộ (CT 202) forward về CT 201, không qua Internet. Resolver nội bộ bị loại khỏi entity
của D7 (theo yêu cầu triển khai ở [10](../../ai-ml-ndr/10-public-models.md)), nên alert D7
tính trên query của client; query forward của resolver chỉ dùng làm feature phụ.

### 4.2 Capture và replay

- `tcpdump -i vmbr1` trên host, pcap xoay vòng theo giờ, giữ toàn bộ (ổ `hdd-other`).
- Replay bằng Docker image ghim phiên bản Zeek 9.0.1 và Suricata 8.0.x + ET Open (snapshot
  rule ghi vào manifest) + `sensor/zeek/site/ndr/*.zeek` của teammate (bản sao có ghi commit,
  `redef` subnet sang `10.77.0.0/24`).
- Output: `data/lab-v3/<run-id>/{conn,dns,http,ssl,ssh,ftp,files,smb_*,dce_rpc,notice}.jsonl`
  + `eve.jsonl` + `run.json`; `ndr dataset-qc` chạy sau mỗi ngày.

### 4.3 Benign

Chạy liên tục bằng systemd timer, mỗi máy một profile, lịch ngày/đêm, tham số ngẫu nhiên:

| Hoạt động | Máy | Mục đích |
|---|---|---|
| Duyệt web (danh sách site phổ biến), apt, NTP | client1–3, victim | Nền HTTP/TLS/DNS thật |
| SSH quản trị, thỉnh thoảng sai mật khẩu 1–3 lần | client → victim, service | Hard negative D3 |
| FTP upload/download | client → victim | Nền FTP |
| SMB đọc/ghi share, đăng nhập Windows | client → win | Hard negative D6 |
| Monitoring scrape 15/30/60 s | service → mọi máy | Hard negative D5 |
| Backup rsync ban đêm | victim → service | Hard negative D5/D1 |
| Quét kiểm kê nmap hợp lệ hằng ngày | service → LAN | Hard negative D2 |
| Truy vấn CDN/antivirus tên dài | client | Hard negative D7 |

### 4.4 Tấn công

Runner (`lab/pve/attacks/`) đọc lịch, chạy từng run, ghi `run.json`. Mỗi detector ≥ 10 run,
≥ 3 biến thể, tham số ngẫu nhiên; implant chạy trên máy đang có benign. "Né ngưỡng" = dưới
ngưỡng script teammate tại commit đã ghi.

| Detector | Biến thể thường | Biến thể né ngưỡng |
|---|---|---|
| D2 | nmap `-sS` nhanh, masscan | nmap `-T1/-T2`, quét ngang 1 port nhiều host |
| D3 | hydra SSH/FTP, spraying | 1 lần thử / 10–30 s; thành công sau nhiều lần sai |
| D5 | `sim/victim/beacon.py` (teammate), chu kỳ 5–60 s | jitter 30–60 %; chu kỳ 300–900 s; HTTPS |
| D6 | impacket psexec, smbexec, wmiexec, atexec | thao tác giãn cách, tài khoản hợp lệ |
| D7 | `sim/victim/dns_exfil.py`, iodine, dnscat2 | 1 query / 10–60 s; label < 40 ký tự |

D1 đánh giá trên mọi run; một họ tấn công được giữ riêng hoàn toàn khỏi train D1.

### 4.5 Nhãn và lịch

- `run.json`: `attacker_ip`, `victim_ip`, `start_ts`, `end_ts`, `detector`, `variant`,
  `evasive: bool`, `cv_group`. Gán nhãn cửa sổ theo cơ chế hiện có (cặp tấn công + chồng lấn
  thời gian; cùng attacker khác đích trong lúc chạy → loại khỏi metric).
- Benign liên tục ≥ 7 ngày sau smoke:

| Ngày | Vai trò | Tấn công |
|---|---|---|
| 1–2 | Train | Biến thể train |
| 3–5 | Calibration | Không |
| 6–7 | Báo cáo | Chỉ biến thể/họ giữ riêng |

- Gán biến thể vào train hoặc báo cáo được chốt trong file `configs/lab-v3-splits.json` trước khi chạy.

### 4.6 Smoke

Lượt 6 giờ trước khi chạy chính thức: mỗi loại tấn công xuất hiện trong log Zeek với nhãn
đúng; QC sạch; benign generator ổn định; pcap/replay đủ log.

## 5. Model

### 5.1 Feature

- Feature set hiện có (không phụ thuộc IP và quy mô mạng; port theo nhóm dịch vụ).
- **Cửa sổ dài** theo máy nguồn: 30 phút, 1 giờ, 6 giờ — thất bại tích lũy, đích mới tích lũy,
  độ đều chu kỳ nhiều giờ, query DNS tích lũy theo eTLD+1.
- **Lớp 0:** số notice `NDR::*` và alert Suricata (theo category, severity) của cùng máy
  trong cửa sổ; điểm heuristic hiện có.
- Mỗi feature set có phiên bản; model ghi phiên bản; nạp lệch phiên bản → từ chối.

### 5.2 Thành phần

| Detector | Có giám sát | Bất thường |
|---|---|---|
| D2, D3, D5, D6, D7 | LightGBM (`n_estimators ≤ 100`, `num_leaves ≤ 8`, `min_child_samples ≥ 5`), train trên benign ngày 1–2 + tấn công train PVE | Isolation Forest trên feature set của detector, fit trên benign mạng đích |
| D1 | — | Isolation Forest trên conn |

- D5 giữ hai mức `suspicion` / `confirmed`, mỗi mức calibrate riêng.
- Hyperparameter chọn bằng CV giữ lại từng biến thể, chỉ trong dữ liệu train.
- Hard negative benign ngày 1–2 là nhãn 0 trong train.

### 5.3 Calibration

- Mỗi thành phần → p-value conformal trên benign mạng đích; alert khi `min p ≤ α/m`
  (Bonferroni, m = 2 cho D2–D7, m = 1 cho D1); `α = F / W_day ≤ 0.01`.
- Ngân sách lab: **F = 1 alert/ngày** cho mọi detector (mỗi mức của D5).
- Sàn: `|B| ≥ max(2, m)/α`, tức ≥ 2 ngày calibration với F = 1. Muốn F nhỏ hơn phải có
  nhiều ngày calibration hơn.
- `ndr recalibrate` trên mạng đích: ngày benign đầu fit Isolation Forest, các ngày sau
  calibration (tách rời). VMware cần **≥ 3 ngày benign**.
- Model ghi `calibration_source` (`lab` hoặc `target`); `ndr stream` chỉ nạp `target`.

### 5.4 Điều kiện giữ LightGBM

Cần đạt cả ba, đánh giá sau khi có benign VMware (trước đó LightGBM là tạm):

1. Probe phân biệt benign PVE và benign VMware trên feature của model: ROC-AUC ≤ 0.75.
2. Trên biến thể giữ riêng (PVE ngày 6–7), ở cùng FP/ngày: recall cao hơn script Zeek của
   teammate và heuristic.
3. Ablation bỏ feature lưu lượng không làm mất lợi thế.

Không đạt → detector chạy bằng Isolation Forest + lớp 0, ghi rõ trong card và báo cáo.

### 5.5 D8

Ghép detection ML, notice Zeek, alert Suricata theo (máy nguồn, máy đích, khoảng thời gian)
→ risk 0–100 bằng trọng số cố định (`risk/engine.py`), gộp trùng theo máy + kịch bản. Risk
≥ ngưỡng response → `ndr-ml-alerts` với trường mà `ndr-response` dùng (`source.ip`,
`destination.ip`, kịch bản, MITRE).

## 6. `ndr stream` worker

| Mục | Thiết kế |
|---|---|
| Ingest | Filebeat thứ hai (registry riêng, disk queue) → Redis list `ndr:raw`; worker `LMOVE` sang `ndr:processing`, xóa sau khi ghi ES thành công (at-least-once) |
| Xử lý | Micro-batch 60 s theo thời gian sự kiện; cho phép trễ 2 phút; trễ hơn → bỏ và đếm |
| Trạng thái | Buffer 6 giờ trong RAM; khởi động lại → dựng lại từ log 6 giờ trong ES |
| Idempotent | `_id` = hash(detector, entity, window_start, level); ghi lại chỉ đè |
| ES lỗi | Spool JSONL trên đĩa, gửi lại khi ES sống |
| Redis lỗi | Filebeat giữ hàng đợi đĩa; rule/response cũ không ảnh hưởng |
| Nạp model | Kiểm `SHA256SUMS`, phiên bản feature, `calibration_source == "target"`; sai → không chạy |
| Giám sát | Heartbeat mỗi phút vào `ndr-ml-health` (lag, record/s, trễ bị bỏ, phiên bản model); Kibana rule khi mất heartbeat > 5 phút |
| Tài nguyên | ML VM `192.168.230.133`, 4 vCPU, 8 GB; Docker Compose (Redis + worker) + systemd |

## 7. Đánh giá

Tiêu chí, split và các phép so sánh chốt trong spec/split file trước khi thu dữ liệu. Run báo
cáo không dùng cho lựa chọn nào; mọi số liệu lấy từ artifact `eval.json`.

### 7.1 PVE (ngày 6–7)

So sánh trên cùng pcap replay: (1) script Zeek teammate, (2) Suricata ET Open, (3) heuristic,
(4) chỉ Isolation Forest, (5) ML đầy đủ sau D8.

- Recall theo run (Wilson CI), MTTD, FP/ngày mức alert sau D8 (Poisson CI); tách biến thể
  thường / né ngưỡng.
- Cùng FP/ngày: ngoài cấu hình mặc định F = 1 (§5.3), đo thêm một lượt với ngân sách ML đặt
  bằng FP/ngày quan sát của script Zeek trên cùng benign; nếu script 0 FP thì lượt đó dùng
  F = 1 và báo FP cả hai bên.

### 7.2 VMware

- Teammate: benign ≥ 3 ngày (recalibrate), sau đó ≥ 1 ngày benign + tấn công bằng runner Kali
  của mình (mỗi detector ≥ 5 run, có biến thể né ngưỡng, nhãn tự ghi). FP/ngày đo trên phần
  benign không dùng cho recalibrate.
- Đo trực tiếp `ndr-ml-alerts` so với alert Kibana rule NDR cùng khoảng; export log để replay
  offline cho tái lập.

### 7.3 Tiêu chí thành công (mỗi detector, trên VMware)

| Tiêu chí | Đạt khi |
|---|---|
| Chính | Cùng FP/ngày: recall biến thể né ngưỡng **cao hơn** script Zeek; không thấp hơn trên biến thể thường |
| FP | Ước lượng điểm ≤ F sau recalibrate, có CI |
| Độ trễ | D2/D3/D6/D7 và D5 `suspicion`: < 60 s từ lúc đủ bằng chứng; D5 `confirmed`: 5–15 phút |
| Probe | Theo §5.4 |

Không đạt → báo cáo không đạt kèm lý do, chuyển dự phòng; không chỉnh sau khi xem số báo cáo.

## 8. Kiểm thử

- **Batch = stream:** cùng log → `ndr infer` và `ndr stream` cho detection giống hệt (golden test).
- **Tích hợp:** Docker Redis + ES test; replay một run; kiểm tra detection/alert; khởi động lại
  giữa chừng (không trùng, dựng lại trạng thái), dữ liệu trễ, từ chối model sai.
- Unit cho feature cửa sổ dài, feature lớp 0, runner ghi nhãn, recalibrate tách fit/calibration.
- Bộ test hiện có giữ xanh; job nặng chạy qua `.scratch/heavy` (giới hạn bộ nhớ).

## 9. Bàn giao và phân công

| Bên | Việc |
|---|---|
| Mình | Lab PVE (`lab/pve/`), corpus, model, `ndr stream`, Docker Compose, đánh giá PVE, runner Kali, báo cáo |
| Teammate | Tạo ML VM `.133`, cài Filebeat thứ hai, import Kibana rule, thêm policy response, chạy benign ≥ 3 ngày + ngày tấn công |

Gói bàn giao (trong repo này, `deploy/vmware/`): cấu hình Filebeat thứ hai, Docker Compose,
JSON Kibana rule (`ndr-ml-alerts`, heartbeat), đoạn thêm vào `response-policy.toml`, runner
Kali, runbook tiếng Việt.

## 10. Rủi ro và giới hạn

| Rủi ro | Xử lý |
|---|---|
| Lab PVE ít máy → LightGBM học đặc trưng lab | Feature không phụ thuộc IP/quy mô; implant trên máy benign; CV giữ biến thể; probe PVE↔VMware; dự phòng Isolation Forest |
| PVE 4 nhân / 15 GB | Tắt `tracecat`, `agents`; replay offline; Windows 4 GB |
| ISO Windows Server eval không tải được | Dùng Windows 11 Enterprise eval; nếu cũng không được thì D6 chỉ đánh giá trên VMware |
| Teammate không đủ thời gian chạy VMware | Kết quả PVE vẫn đầy đủ; tiêu chí VMware ghi "chưa đo" |
| Script teammate đổi ngưỡng | Ghi commit teammate trong manifest; so sánh theo commit đó |

## 11. Quan hệ với tài liệu hiện có

- Thay §6.4 của [09](../../ai-ml-ndr/09-ml-redesign.md) bằng §5.4 ở đây cho giai đoạn này;
  §6.2 (PVE) được mở rộng bằng §4.
- `models-public/` chỉ dùng để kiểm tra feature và so sánh, không triển khai.
- Cập nhật 02 (§2.2 Filebeat thứ hai, worker), 04, 07, 08 khi triển khai.

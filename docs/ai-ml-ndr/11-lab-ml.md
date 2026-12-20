# ML trên lab thật (lab-v3) và stream worker

> Ngày: 2026-12-12. Thiết kế: [`../superpowers/specs/2026-12-12-ml-lab-streaming-design.md`](../superpowers/specs/2026-12-12-ml-lab-streaming-design.md).
> Thay lớp ML public ([`10-public-models.md`](./10-public-models.md)) trong giai đoạn này. Số liệu report lấy từ `data/lab-v3/eval/eval.json`, `data/lab-v3/eval/eval-matched.json` và `models-lab-v3/*/metadata.json`; probe benign VMware chưa đo.
>
> **Báo cáo lịch sử của pipeline lai**, không phải hướng dẫn triển khai đích. [Thiết kế ba lớp](../superpowers/specs/2026-12-21-ndr-three-layer-design.md) bỏ guard và feature lớp 0 khỏi ML; không diễn giải các số bên dưới là kết quả ML độc lập.

## 1. Mục tiêu và phạm vi

- Model học trên benign + attack của lab PVE, calibrate trên benign của **mạng đích** (VMware), ngưỡng theo ngân sách FP/ngày thay vì ngưỡng cố định.
- Bắt biến thể né ngưỡng: beacon jitter/chu kỳ dài, brute force chậm, exfil chậm, scan chậm, lateral giãn cách.
- Trong pipeline lịch sử, heuristic là baseline, feature `l0_heuristic` và điều kiện guard của scorer. Nhánh `full_no_layer0` chỉ bỏ feature lớp 0, vẫn giữ guard.
- Trong phạm vi: D1, D2, D3, D5, D6, D7, D8. Ngoài phạm vi: D4 (không có trong kịch bản teammate), học trọng số D8, IPS inline, Kafka.
- Model public không còn được triển khai; `models-public/` chỉ giữ để so sánh/kiểm tra feature.

## 2. Lab PVE

### 2.1 Topology

| Mạng | Máy | Vai trò |
|---|---|---|
| vmbr1 LAN `10.77.0.0/24`, gateway host `.1`, được capture | CT 200 `ndr-victim` `.10` | SSH, vsftpd, Apache/DVWA; benign + đích |
| | CT 210–212 `ndr-client1..3` `.11–.13` | Người dùng benign; nơi chạy implant và attacker LAN |
| | VM 400 `ndr-win` `.40` | SMB share, đích lateral, Windows Update/telemetry |
| | CT 202 `ndr-service` `.30` | Web nội bộ, monitoring, backup, resolver nội bộ |
| vmbr2 WAN `10.88.0.0/24` | CT 201 `ndr-attacker` `10.88.0.20` | C2, DNS tunnel server, attacker ngoài |
| vmbr0 | CT 220 `ndr-replay` | Docker replay Zeek/Suricata, bind `/mnt/hdd-other/ndr-lab` |

- Mọi máy LAN ra Internet qua NAT của host; firewall host chặn `10.88.0.0/24` ra Internet. DNS tunnel dùng zone lab, resolver CT 202 forward về CT 201.
- VM 300 `tracecat` và CT 101 `agents` tắt (không xóa) trong thời gian thu dữ liệu.
- Kiểm tra topology: `uv run ndr labgen inventory --json` (ok=true chỉ khi đủ máy).

### 2.2 Capture và replay

- **Capture tách hai luồng** trên host: `internal` (`tcpdump -Q in`, chỉ LAN↔LAN) và `external` (không phải LAN↔LAN, cả hai chiều); pcap xoay vòng theo giờ trên `hdd-other`.
- `daily.sh` (01:10) merge hai luồng của từng giờ đã đóng rồi replay mỗi giờ một lần qua Docker: Zeek 9.0.1 + Suricata 8.0.x + ET Open snapshot ghim ngày, sha256 rule ghi trong manifest; site script copy từ repo teammate kèm commit, `redef` subnet sang `10.77.0.0/24` (không đổi ngưỡng).
- Output `raw/<ngày>/<giờ>/raw/` gồm `conn,dns,http,ssl,ssh,ftp,files,smb_mapping,smb_files,dce_rpc,notice` + `eve.json`; marker `.complete` chỉ ghi khi replay đã phủ cửa sổ capture.
- Replay thủ công một pcap:

```bash
uv run ndr labgen replay --pcap <pcap> --labels <labels.json> \
  --out <raw_dir> --site lab/pve/zeek-site --rules <snapshot_dir>
```

### 2.3 Timer, chuẩn bị ngày và retention

- `ndr-capture.service` chạy liên tục; `ndr-benign@<profile>.timer` kích hoạt 00:00 mỗi ngày (oneshot, có `RuntimeMaxSec`, bỏ action đã trễ); `ndr-daily.timer` chạy 01:10.
- `lab/pve/daily.sh` (chạy lại bằng `--day YYYY-MM-DD`; `--dry-run` chỉ liệt kê pcap sẽ nén ở bước retention rồi thoát, không merge/replay): merge + replay mọi giờ đã đóng, dựng day manifest (mỗi máy LAN một run benign mỗi giờ, trừ giờ trùng attack của máy đó, cộng nhãn attack), `prepare_lab_v3`, **cắt benign theo host nguồn** (`id.orig_h`) để mỗi flow chỉ nằm trong một run benign và traffic attack chỉ nằm trong run của attacker, rồi `ndr dataset-qc`.
- Run chuẩn bị nằm ở `/mnt/hdd-other/ndr-lab/runs/<ngày>/`; bản dùng để train/eval chép về `data/lab-v3/` (gitignore).
- Retention (R62): chỉ nén (zstd/gzip, không đổi mtime) pcap của **ngày trước đã replay đủ giờ + prepare + QC sạch**. QC sạch nghĩa là entry QC mới hơn `.complete` mới nhất của ngày (QC chạy sau lần replay cuối) và chỉ có cờ cấu trúc của lab (`window_coverage`, `internal_gap`, `distinct_ts:eve`, `exact_duplicates:eve`, `duplicate_capture` — do cửa sổ benign một giờ cắt theo host, ngày thu lẻ và dòng flow Suricata dùng chung timestamp); cờ khác (vd `distinct_ts:conn`, `dns_split`, `attack_peer_contact`) giữ pcap nguyên để replay lại. Bản nén **giữ vô hạn, không xóa**. Không bao giờ nén ngày đang xử lý. Dưới 25 GB trống thì bỏ qua merge ngày mới, capture vẫn chạy.

## 3. Dữ liệu

### 3.1 Benign và hard negative

Mỗi profile chạy bằng timer, seed theo ngày, tham số ngẫu nhiên:

| Hoạt động | Máy | Vai trò |
|---|---|---|
| Web (site phổ biến), apt, NTP | client1–3, victim, Windows | Nền HTTP/TLS/DNS thật |
| SSH quản trị mỗi 25–40 phút, 1–3 lần sai mật khẩu rồi đăng nhập đúng | client → victim/service | Hard negative D3 |
| FTP upload/download | client → victim | Nền FTP |
| SMB đọc/ghi share mỗi 10–15 phút, backup SMB ban đêm | client → win, service → win | Hard negative D6 |
| Monitoring scrape 15/30/60 s | service → mọi máy | Hard negative D5 |
| Backup rsync ban đêm | victim → service | Hard negative D5/D1 |
| Quét kiểm kê nmap hợp lệ hằng ngày | service → LAN | Hard negative D2 |
| DNS tên dài/CDN/antivirus | client | Hard negative D7 |

### 3.2 Biến thể tấn công

Ngưỡng dưới đây là hằng số trong script teammate (`lab/pve/zeek-site/ndr/*.zeek`, giữ nguyên khi copy); biến thể "né" được chọn để nằm dưới ngưỡng đó.

| Detector | Biến thể thường | Biến thể né ngưỡng | Ngưỡng teammate bị né |
|---|---|---|---|
| D2 | `nmap_fast`, `masscan` | `nmap_slow` (`-T1`), `nmap_horizontal` (`-T2`, 1 port nhiều host) | 20 port / 60 s |
| D3 | `hydra_ssh`, `hydra_ftp`, `spray` (60 lần/phút) | `hydra_slow` (1 lần/20 s), `success_after_fail` | 10 fail / 60 s mỗi dịch vụ |
| D5 | `beacon_fast` (10 s) | `beacon_jitter` (600 s ± 50 %), `beacon_https` (900 s) | 8 conn / 5 phút, CV ≤ 0.2, chu kỳ 2–300 s |
| D6 | `psexec`, `smbexec`, `wmiexec`, `atexec` | `smb_slow` (giãn cách 120 s), `smb_valid_account` | không có `detect-*` cho D6; nhắm rule Suricata và heuristic |
| D7 | `dns_fast` (0.2 s), `iodine`, `dnscat2` | `dns_slow` (1 query/30 s, label 24 ký tự) | 30 tên unique / 60 s, label ≥ 40, entropy ≥ 3.5, 5 query dài |

- Mỗi biến thể là một run có `run.json`: `kind`, `scenario` (port_scan, brute_force, c2_beaconing, lateral_movement, dns_tunneling), `variant`, `attacker_ip`, `victim_ip` (peer on-wire; D7 là resolver `10.77.0.30`, D5 là `10.88.0.20`), `start_ts/end_ts`, `evasive`, `cv_group`.
- Listener CT 201 không lên (exit 75/76) → `LabRunAborted`, **không ghi nhãn**; run lỗi khác vẫn có nhãn kèm `exit_code` trong `notes`, và ngày bị chặn nếu một run attack không có conn.

### 3.3 Nhãn và split

- Nhãn cửa sổ theo cặp tấn công + chồng lấn thời gian. Giờ benign của chính máy attacker/victim trùng attack bị bỏ (margin 5 phút); máy khác vẫn giữ giờ đó. Cửa sổ của cùng attacker nhưng khác đích trong lúc run chạy bị loại khỏi metric.
- **Ranh giới ngày**: run day = `lab_day(start_ts)` — ngày theo **+07 cố định** (`Asia/Ho_Chi_Minh`), không phụ thuộc timezone host và không quy đổi sang UTC — dùng cho cả thu (`daily.sh`, tên pcap, manifest), `ndr split-v3` và `lab-train`/`lab-eval`. Lịch thực tế có 9 ngày thu local 2026-12-12 → 2026-12-20; ngày 2026-12-20 được `ndr-daily.timer` 01:10 ngày 21 xử lý.
- Lịch thu thực tế 9 ngày: ngày 1–2 (2026-12-12, 12-13) train, ngày 3–5 (12-14 → 12-16) calibration, ngày 6–7 (12-17, 12-18) report, bổ sung ngày 8 (12-19) train để D6 có thực thi thật sau khi cấp quyền admin và ngày 9 (12-20) calibration; split chốt bằng `--train-days 1-2,8 --calibration-days 3-5,9 --report-days 6-7`.
- `configs/lab-v3-splits.json` là nguồn duy nhất gán biến thể → `train|report`, chốt trước khi chạy. Report không dùng cho bất kỳ lựa chọn feature/model/ngưỡng nào.
- D5 report chỉ có biến thể né ngưỡng `beacon_https`; recall biến thể thường của D5 không đo trên ngày report (giới hạn, §10).
- D1 chấm trên mọi run; đánh giá report của D1 dùng ngày 6–7.

## 4. Feature

### 4.1 Cửa sổ và entity

- Cửa sổ ngắn theo detector như cũ (D2 5 phút, D3 5 phút, D5 15 phút/1 h, D6 10 phút, D7 5 phút) — xem [`09-ml-redesign.md`](./09-ml-redesign.md) §5.
- **Cửa sổ dài** gắn vào mọi snapshot: 1800 s, 3600 s, 21600 s cho conn; 3600 s, 21600 s cho DNS. Feature: số đích mới, đích mới/flow, độ đều chu kỳ (`lw*_interval_*`), tỷ lệ port class, `lw21600_first_contact_cv`, `lw21600_max_gap_ratio`, `lw_coverage_sec`.
- **Entity-level 6 h**: D5 cặp `(src,dst)` có `lwp_count`, `lwp_interval_cv`, `lwp_interval_median`, `lwp_interval_mad_ratio`, `lwp_insufficient`; D7 `(src, eTLD+1)` có `lwd_count`, `lwd_unique_names`, `lwd_label_len_mean`, `lwd_label_entropy_mean`, `lwd_interval_cv`, `lwd_insufficient`.
- Mọi aggregate chỉ tính từ record trong cửa sổ (không phụ thuộc lượng history đã nạp) để train/serve khớp nhau.
- D7 loại entity có nguồn là resolver (`LAB_RESOLVERS = {10.77.0.30}` và `--resolvers`); query forward của resolver chỉ còn là feature phụ.

### 4.2 Lớp 0

- `l0_notice_total`, `l0_notice_<slug>` (port_scan, ssh_bruteforce, ftp_bruteforce, c2_beacon, dns_tunneling, intel, other) và `l0_suricata_total`, `l0_suricata_sev_<1..3>`, `l0_suricata_cat_<attempted_admin|policy_violation|trojan|malware|other>` của cùng máy trong cửa sổ.
- `l0_heuristic` lặp lại điểm heuristic của chính detector để model học được ngữ nghĩa; builder tính nó từ feature **trước** khi merge block lớp 0 nên không đọc được key `l0_*` (D7 không dùng `l0_heuristic`).
- Biến thể né ngưỡng có `l0_*` toàn 0; đánh giá có ablation `full_no_layer0` để phát hiện model dựa quá nhiều vào notice teammate.

### 4.3 Phiên bản

- Mỗi detector có `feature_set_version` trong code (`ndr/features/*.py`); model ghi lại trong `metadata.feature_set_version`. Worker stream so `feature_set_version` với hằng số code; đường batch hai thành phần so **danh sách feature** của model với danh sách của detector — lệch thì từ chối chấm.
- Long-window và layer-0 có phiên bản riêng (`LONG_WINDOW_VERSION`, `LAYER0_VERSION`) để đổi feature phải đổi version.

## 5. Model

### 5.1 Hai thành phần

| Detector | Có giám sát (LightGBM) | Bất thường (Isolation Forest) |
|---|---|---|
| D2, D3, D5, D6, D7 | Fit trên benign ngày 1–2 + attack train PVE | Fit trên benign train, refit benign mạng đích khi recalibrate |
| D1 | — | Isolation Forest trên conn |

- File mỗi detector (D5 có hai mức `suspicion`/`confirmed`): `supervised[_<level>].joblib`, `iforest[_<level>].joblib`, `calibration[_<level>]_supervised.npz`, `calibration[_<level>]_iforest.npz`, `metadata.json`, `popularity.json` (D5).
- Cả hai thành phần đọc **toàn bộ** vector feature của detector (kể cả `lw*`, `lwp_*`, `lwd_*`); model dir tự mô tả qua `metadata.features`.
- LightGBM bị chặn hyperparameter: `n_estimators ≤ 100`, `num_leaves ≤ 8`, `min_child_samples ≥ 5`, `subsample = 0.8` (kèm `subsample_freq = 1`); override chỉ nhận key đã có trong `LGBM_PARAMS`.

### 5.2 Calibration và ngưỡng

- Mỗi thành phần → p-value conformal trên benign calibration; alert khi `min(p_supervised, p_iforest) ≤ α/2` (Bonferroni `m = 2`; D1 `m = 1`).
- `α = min(F / W_day, 0.01)`; ngân sách lab `F = 1` alert/ngày cho mọi detector, mỗi mức D5 một ngân sách riêng.
- Sàn mẫu: `|B| ≥ ceil(max(2, m)/α)` (≥ 2 ngày calibration với `F = 1`). Không đủ → detector bị skip, không tạo model giả.
- D5 hai mức calibrate riêng (`metadata.calibration.levels.<level>.{alpha, benign_windows}`); metadata ghi `calibration_source` (`lab`/`target`).
- Khi so khớp ngân sách với script Zeek trong đánh giá, FP/ngày quan sát của mỗi detector được **chia đều cho các mức được chấm** (D5 hai mức). `budget_applied_per_level` ghi **F yêu cầu** cho từng mức, không phải ngân sách hiệu lực sau cap `alpha`. Lượt so khớp ghi ra `data/lab-v3/eval/eval-matched.json`.

### 5.3 Guard và cửa sổ alert-eligible

- Cửa sổ D5/D7 chỉ được phát khi **count cửa sổ ngắn ≥ `min_events` hoặc count entity 6 h ≥ `min_events`**; nhờ vậy beacon 300–900 s và exfil 1 query/30–60 s vẫn có snapshot.
- `min_events` khi hiệu chuẩn trên lab: D3 = 1 (guard `auth_fail_count ≥ 5` vẫn chặn alert) và D7 = 3 (guard ≥ 3 tên); D2/D5/D6 giữ mặc định. Model public/`prelab` giữ nguyên giá trị production.
- Mật độ hard negative tăng từ ngày 2026-12-14 (SMB mỗi 10–15 phút, SSH quản trị mỗi 25–40 phút) để D3/D6 có đủ cửa sổ benign; ngày train 12–12/12–13 dùng profile cũ.
- Guard alert đi theo cùng ngữ nghĩa: `beacon_guard = conn_count ≥ 8 or lwp_count ≥ 8`; `dns_guard = unique_subdomains ≥ 10 or lwd_unique_names ≥ 10`. D2/D3/D6 có guard riêng theo heuristic; D4 luôn qua (window là download).
- Calibration của D5/D7 chỉ dùng **cửa sổ benign qua guard**; `W_day` cũng tính trên tập này, nên `FP/ngày ≤ α × (cửa sổ qua guard/ngày)` thay vì bị phạt oan bởi cửa sổ không thể alert. Metadata ghi `calibration.levels.<level>.guard_eligible_windows` và `training.calibration_guard_windows`.
- Hệ quả: số cửa sổ benign của D5 tăng mạnh (entity gate), ngân sách vẫn đúng theo ngày; D2/D3/D6 giữ calibration trên toàn bộ cửa sổ benign.

### 5.4 Điều kiện giữ LightGBM

Chỉ giữ thành phần có giám sát khi đạt **cả ba** (đánh giá sau khi có benign VMware; trước đó là tạm):

1. Probe phân biệt benign PVE và benign VMware trên feature của model: ROC-AUC ≤ 0.75.
2. Trên biến thể giữ riêng (ngày 6–7), ở **cùng FP/ngày**: recall cao hơn script Zeek và heuristic, không chỉ cao hơn nhờ volume.
3. Ablation bỏ feature lưu lượng không làm mất lợi thế.

Không đạt → detector chạy Isolation Forest + lớp 0, ghi rõ trong model card và báo cáo. Trên PVE chưa có benign VMware nên probe chưa đo; ablation hiện có trong harness là bỏ `l0_*` (chưa có ablation bỏ feature lưu lượng). Số đo và quyết định chi tiết: `docs/ai-ml-ndr/audits/lab-v3.md`.

## 6. `ndr stream`

### 6.1 Luồng

```
Zeek/Suricata (sensor) → Filebeat#2 (disk queue, raw fields)
  → Redis list ndr:raw (ML VM) → worker BLMOVE sang ndr:processing
  → micro-batch 60 s theo event time → scoring (dùng chung runtime với ndr infer)
  → ndr-ml-detections / ndr-ml-alerts / ndr-ml-health (ES)
```

- Filebeat#2 là instance riêng (registry, `path.data`, queue disk riêng), `filestream` + `ndjson` giữ **trường Zeek gốc** (`ts`, `id.orig_h`, `note`...), không dùng `modules.d/ECS` để kết quả trùng replay; bỏ event `stats` của Suricata.
- Cấu hình worker: TOML `--config` (`deploy/vmware/stream.example.toml`) + env `NDR_*`; Redis chỉ publish loopback hoặc giới hạn firewall MGMT.

### 6.2 Trạng thái và xử lý

| Mục | Hành vi |
|---|---|
| Batch | 60 s event time; cho phép trễ 120 s; watermark = `max_ts − 120`; cửa sổ chỉ phát khi bucket end đã đóng |
| Trạng thái | Buffer 6 h trong RAM (`RollingState`); cửa sổ đang giữ phát khi event mới đóng bucket; rebuild sắp xếp một lần |
| Khởi động lại | Dựng lại 6 h từ ES qua PIT, sort `_shard_doc`; seed `scored_through`/`last_emitted_end` tại biên căn lề ≤ `max_ts`; truncate scratch để không đếm đôi |
| Backlog sau rebuild | Entry ≤ `rebuilt_max_ts` bị bỏ và đếm `skipped_rebuilt`, trừ conn `uid` chưa có trong rebuild (conn dài mở trước restart) thì replay; `rebuilt_uids` chỉ lấy từ conn |
| Late | Event mới có `ts < last_emitted_end` hoặc `< max_ts − 120` bị bỏ, đếm `dropped_late`; event đúng biên `last_emitted_end` được giữ và mở cửa sổ kế; conn dùng lateness + duration vì Zeek ghi conn lúc đóng |
| Idempotent | `_id` = hash(rule/detector, entity type + src/dst/port, `window.start`, level); ghi lại chỉ đè |
| Alert | `alert_id` ổn định theo nhóm đang mở (`entity_key + scenario`, TTL 1800 s); rule-only lấy entity theo shape của detector kịch bản |
| ACK | `LREM` chỉ sau khi batch chứa entry đã ghi ES xong; crash để entry lại `ndr:processing` và replay |
| ES lỗi | Spool JSONL trên đĩa, flush trước khi index batch sống; lỗi 4xx vĩnh viễn → `dead/`, không chặn hàng đợi |
| Redis lỗi | Filebeat giữ disk queue; rule/response cũ không ảnh hưởng |
| Scoring lỗi | Bỏ entry lỗi parse; lỗi scoring backoff **không** `LREM` |
| Heartbeat | Mỗi 60 s vào `ndr-ml-health`: `events`, `records_per_sec`, `lag_sec`, `dropped_late`, `skipped_rebuilt`, `skipped_unconsumed`, `scoring_errors`, `evicted`, `batches`, `detections`, `spool_pending`, `dead_letters`, `model_versions`, `rebuilt_events`, `rebuild_ok`, `rebuild_skipped_shape` |
| Chi phí | ~1.3 s / 6 000 record cho batch 1 h horizon (`tests/integration/test_stream_parity.py::test_score_cost_at_a_one_hour_horizon`; số đo test, không phải lab) |

### 6.3 Kiểm tra khi nạp model

Worker chỉ chạy khi: mọi file model có trong `SHA256SUMS` và hash khớp; `metadata.feature_set_version` bằng hằng số code của detector; `calibration_source == "target"`. Sai → dừng, không chấm điểm. Bundle `models-lab-v3/` (kèm `SHA256SUMS`) được copy sang ML VM và verify sums, sau đó `ndr recalibrate` **trên ML VM** bằng benign VMware đã thu, rồi mới start worker. Đây là đường duy nhất; `models-public/` bị loại theo chính sách lab-v3 (chỉ so sánh feature) — `anomaly`/`malware` khớp version hiện tại còn `beacon`/`brute`/`dns`/`lateral`/`scan` lệch nên `recalibrate` từ chối.

## 7. D8 — gộp tín hiệu

- Gộp detection ML + notice Zeek + alert Suricata trong cửa sổ 30 phút theo entity; risk 0–100 bằng trọng số cố định (`ndr/risk/engine.py`); rule-only và ML cùng nhóm thì gộp, rule-only không có ML thì nhóm theo kịch bản suy từ `rule.id/name`.
- Identity nhóm = toàn bộ entity; rule-only nhận shape entity của detector kịch bản (scan/brute/lateral/malware `{src_ip}`; beacon cặp; DNS host+domain). `alert_id` ổn định theo nhóm đang mở.
- Destination của rule seed giữ trong `evidence.rule_dst_ips`/`rule_dst_ports`; `rule_seed` chỉ đặt `dst_ip` (không có `dst_port`), nên `alert_doc` điền `destination.ip` từ đó khi entity không có đích (ví dụ port scan), còn `destination.port` chỉ có khi ML entity mang `dst_port`.
- Document `ndr-ml-alerts` (ECS-ish) chứa các trường `ndr-response` dùng: `source.ip`, `destination.ip`, `destination.port` (chỉ khi entity có), `network.transport`, `ndr.risk`, `ndr.level`, `ndr.scenario`, `ndr.evidence`, `mitre.tactic/technique`, `response.recommended/auto_action/approval_required`, `alert.{id,status,first_seen,last_seen,count}`, `rule.id`, `event.ingested` (mốc `timestamp_override` của rule Kibana).
- Kibana Detection Engine lọc `ndr.risk >= 60` với **một** chế độ: rule tổng `ndr-ml-high-risk`, **hoặc** bốn rule theo kịch bản (`ndr-ml-lan-scan`, `ndr-ml-bruteforce`, `ndr-ml-c2-beaconing`, `ndr-ml-lateral`) khi cần playbook opt-in khớp `rule_id` — không tạo đồng thời cả hai (alert nhân đôi). Rule đặt `timestamp_override = event.ingested`. Mặc định rule mang tag `ndr-alert-only` và **không có playbook active**, nên `ndr-response` kết thúc `alert_only` (Kibana + Cases), không block/isolate. Không có playbook DNS tunnel; alert DNS luôn `alert_only`. Heartbeat là rule Kibana Alerting `.index-threshold` `count < 1` / 5 phút trên `ndr-ml-health` (`deploy/vmware/kibana-rule-ndr-ml-health.json`).
- Blocking là **opt-in**: dùng `deploy/vmware/response-policy-optin.toml` (ví dụ active), điền theo inventory và gắn tag đúng: WAN chặn nguồn (`ndr-auto-block`, `direction = source`); LAN endpoint `alert_only` + `asset` inventory, **không `direction`** (`ndr-alert-only`); C2 `Isolate` `direction = destination`, **không `source_ip`** (`ndr-auto-block-dst`). Resolver VMware `192.168.85.2` đã nằm trong `WHITELIST_IPS`; chỉ lab PVE mới thêm `10.77.0.30` trước khi bật C2. Không giữ đồng thời entry alert-only và blocking của cùng `rule`; giữ `max_age = 180` với bản `cases_worker` feb2ed5.

## 8. Đánh giá

### 8.1 Năm nhánh so sánh (+ ablation)

```bash
# Ngân sách mặc định F = 1
uv run ndr lab-eval --runs data/lab-v3 --models models-lab-v3 --compare \
  --out data/lab-v3/eval/eval.json
# Lượt cùng FP/ngày với script Zeek
uv run ndr lab-eval --runs data/lab-v3 --models models-lab-v3 --compare \
  --match-budget --out data/lab-v3/eval/eval-matched.json
```

| Nhánh (`arms`) | Nguồn alert |
|---|---|
| `zeek_script` | notice `NDR::*` trong `notice.jsonl` |
| `suricata` | `eve.json` `event_type == alert` |
| `heuristic` | heuristic hiện có trên cùng snapshot |
| `iforest_only` | chỉ thành phần Isolation Forest, calibrate như nhánh đầy đủ |
| `full` | hai thành phần gộp `min(p)` |
| `full_no_layer0` | như `full` nhưng train/score không có cột `l0_*` (ablation) |

- Mỗi detector tách `plain` (evasive=false) và `evasive` (evasive=true); alert không khớp run nào không tính recall/FP mà báo riêng `attack_unmatched`.
- FP/ngày chỉ tính alert benign. Với nhánh model, chỉ D7 loại entity/notice nguồn resolver; nhánh `zeek_script`/`suricata` loại mọi alert có nguồn `10.77.0.30`. Số bị loại ghi ở `excluded_resolver`.
- Lượt "cùng ngân sách" (`--match-budget`) đặt F của nhánh model bằng FP/ngày quan sát của nhánh Zeek trên cùng benign; Zeek 0 FP thì dùng F = 1 và ghi `match_budget_zero_fp`; kết quả ở `eval-matched.json`.
- Mọi số trong mục này lấy từ `eval.json`/`eval-matched.json` và `metadata.json`, không lấy từ `models-public/`.

### 8.2 Kết quả report

Bảng tổng hợp theo nhánh, điền từ `eval.json`; recall theo run (Wilson CI), FP/ngày alert-level (Poisson CI), MTTD là trung vị giây trên run phát hiện.

| Nhánh | Recall plain | Recall evasive | FP/ngày | MTTD |
|---|---|---|---|---|
| `zeek_script` | 9/23 = 0,391 (CI 0,222–0,592) | 0/18 = 0,000 (CI 0,000–0,176) | 0,000 (CI 0,000–0,495) | 18,36 s |
| `suricata` | 8/23 = 0,348 (CI 0,188–0,551) | 4/18 = 0,222 (CI 0,090–0,452) | 1976,447 (CI 1944,668–2008,615) | 1,44 s |
| `heuristic` | 18/23 = 0,783 (CI 0,581–0,903) | 8/18 = 0,444 (CI 0,246–0,663) | 2,682 (CI 1,638–4,141) | 50,00 s |
| `iforest_only` | 12/23 = 0,522 (CI 0,330–0,708) | 8/18 = 0,444 (CI 0,246–0,663) | 0,402 (CI 0,083–1,176) | 64,45 s |
| `full` | 19/23 = 0,826 (CI 0,629–0,930) | 13/18 = 0,722 (CI 0,491–0,875) | 0,268 (CI 0,032–0,969) | 64,96 s |
| `full_no_layer0` | 19/23 = 0,826 (CI 0,629–0,930) | 13/18 = 0,722 (CI 0,491–0,875) | 0,268 (CI 0,032–0,969) | 64,96 s |

Recall biến thể né ngưỡng ở cùng ngân sách, từ `eval-matched.json` (mỗi ô là `{detected,total}` của biến thể đại diện):

| Biến thể | Zeek | Suricata | Heuristic | IForest | Full |
|---|---|---|---|---|---|
| D2 `nmap_horizontal` | 0/4 | 0/4 | 0/4 | 0/4 | 0/4 |
| D3 `success_after_fail` | 0/2 | 0/2 | 2/2 | 2/2 | 2/2 |
| D5 `beacon_https` | 0/4 | 0/4 | 1/4 | 1/4 | 4/4 |
| D6 `smb_valid_account` | 0/4 | 4/4 | 1/4 | 1/4 | 3/4 |
| D7 `dns_slow` | 0/4 | 0/4 | 4/4 | 4/4 | 4/4 |

Zeek 0 FP/ngày trên 179 run benign nên lượt so khớp dùng F = 1 cho mọi detector (`match_budget_zero_fp=true`; `zero_fp` cho D2/D3/D5/D7, `no_zeek_arm` cho D6) và các nhánh mô hình cho kết quả y hệt lượt mặc định; riêng `full_no_layer0` trong `eval-matched.json` có FP/ngày 0,134 (CI 0,003–0,747) do refit ablation (recall/MTTD không đổi).

Bối cảnh corpus, ngân sách và ablation: 2 ngày benign / 179 run / 7,46 ngày quan sát, 41 run attack; `budget_applied_per_level` = `{D2: 1.0, D3: 1.0, D5:suspicion: 1.0, D5:confirmed: 1.0, D6: 1.0, D7: 1.0}`; `excluded_resolver` = `{zeek_script: 3, suricata: 19, heuristic: 0, iforest_only: 0, full: 0, full_no_layer0: 0}`; ablation `full_no_layer0` cho `nmap_horizontal` 0/4 và tổng 32/41 (cùng `full`), tức bỏ `l0_*` không mất lợi thế. FP/ngày theo từng rule detector của `full`: `NDR-ML-SCAN-001` 0,000, `NDR-ML-BRUTE-001` 0,000, `NDR-ML-BEACON-001` 0,000, `NDR-ML-LATERAL-001` 0,000, `NDR-ML-DNS-001` 0,268.

### 8.3 Tiêu chí thành công (trên VMware)

| Tiêu chí | Đạt khi |
|---|---|
| Chính | Cùng FP/ngày: recall biến thể né ngưỡng **cao hơn** script Zeek; không thấp hơn trên biến thể thường |
| FP | Điểm ước lượng ≤ F sau recalibrate, có CI |
| Độ trễ | D2/D3/D6/D7 và D5 `suspicion` < 60 s từ lúc đủ bằng chứng; D5 `confirmed` 5–15 phút |
| Probe | ROC-AUC ≤ 0.75 (§5.4) |

Không đạt → báo cáo "không đạt" kèm lý do và chuyển dự phòng; không chỉnh sau khi đã xem số report.

## 9. Bàn giao VMware

Bộ `deploy/vmware/` (không sửa repo teammate):

| File | Dùng cho |
|---|---|
| `filebeat-ndr-ml.yml` | Filebeat#2: raw Zeek + `eve.json`, registry/queue riêng |
| `docker-compose.yml` | Redis (`appendonly`, loopback) + worker image |
| `stream.example.toml` | cấu hình worker (Redis, ES, model root, batch/lateness/horizon); biến `NDR_*` đặt trong `/etc/ndr/stream.env` |
| `kibana-rule-ndr-ml.json` | payload rule `ndr-ml-high-risk` (`ndr.risk >= 60`, `timestamp_override: event.ingested`, tag `ndr-alert-only`); runbook dùng rule tổng **hoặc** bốn rule theo kịch bản, không cả hai |
| `kibana-rule-ndr-ml-health.json` | rule Kibana Alerting `.index-threshold`: `ndr-ml-health` mất heartbeat > 5 phút |
| `response-policy-snippet.toml` | tham khảo alert-only, toàn bộ comment; **không append mặc định** |
| `response-policy-optin.toml` | ví dụ blocking active (opt-in): WAN `ndr-auto-block`, LAN endpoint `alert_only` không `direction`, C2 `Isolate` không `source_ip` |
| `runbook.md` | thứ tự cài, smoke check, rollback |

Thứ tự: tạo ML VM `.133` → Docker + repo → `/etc/ndr` (stream.toml/env, CA) → build image → **benign ≥ 3 ngày + `ndr recalibrate` trên ML VM** → Redis + worker → Filebeat#2 → import Kibana rule (mặc định alert-only) → smoke (`ndr-ml-*` indices, heartbeat < 60 s, `rebuild_ok=true`) → đo FP/ngày trên benign không dùng recalibrate + ngày tấn công bằng runner Kali. Chỉ bật blocking sau khi chọn entry từ `response-policy-optin.toml`, điền placeholder và gắn tag.

- `ndr recalibrate --model <model_dir> --runs <benign dirs> --out <model_dir> --fp-budget 1`: một phần ba số run benign đích đầu (sort theo `run_id`, cần **≥ 2 run**) refit Isolation Forest, phần còn lại calibration; model ghi `calibration_source=target`. Toàn bộ corpus cần ≥ 3 ngày benign.
- Rollback: dừng Filebeat#2 → dừng Redis/worker (giữ volume nếu cần điều tra) → xóa index `ndr-ml-*` → xóa rule Kibana ML → nếu đã bật opt-in thì khôi phục `response-policy.toml` và restart response worker. Không ảnh hưởng Filebeat → ES, rule NDR cũ hay response cũ.

## 10. Giới hạn

- Chỉ một môi trường train (PVE); chưa có benign VMware nên probe PVE↔VMware chưa đo, trước đó LightGBM là tạm. Ablation hiện có chỉ bỏ `l0_*`, chưa có ablation bỏ feature lưu lượng.
- Cỡ mẫu report nhỏ (mỗi biến thể 2 run/ngày, thực tế 1–4 run/biến thể, tổng 41 run attack) nên CI rất rộng.
- Ngày 17 mất 5 run lỗi pre-fix (2 `success_after_fail`, 2 `dnscat2`, 1 `masscan`) — không ghi nhãn, không tính là miss; 2 nhãn D6 cũ bị cách ly. Ngày 12 lỗi `iodine` (thiếu `/dev/net/tun`) bị loại tương tự.
- Ngày 14–15 traffic benign từ victim/service thiếu một phần do CT outage; profile benign được làm giàu hard negative từ ngày 13/14.
- D5 không có biến thể thường trong report (chỉ `beacon_https`), nên tiêu chí "không thấp hơn trên biến thể thường" của D5 chưa đo trên PVE.
- D6 chỉ thấy chuỗi execution primitive/SMB, chưa chứng minh lateral thành công; teammate không có script Zeek cho D6 nên baseline D6 là heuristic/rule, không phải `detect-*`.
- D6 đã hiệu chuẩn được (5 970 cửa sổ benign trên 4 ngày calibration 14–16, 20), nhưng ngày train 12–12/12–13 `psexec`/`smb_slow` chỉ tới bước xác thực (chạy trước khi cấp quyền admin cho `labuser`); thực thi thật có ở ngày 19 (train) và ngày 17–18 (report).
- Baseline so sánh phụ thuộc ngưỡng script teammate tại commit ghi trong manifest; teammate đổi ngưỡng thì phải replay/đánh giá lại.
- D8 chưa có feedback analyst (chưa học trọng số); nhãn hiện chỉ từ run.json.
- Alert DNS luôn `alert_only`; resolver VMware `192.168.85.2` đã nằm trong `WHITELIST_IPS`, chỉ lab PVE mới phải thêm `10.77.0.30` trước khi bật C2, nếu không có thể chặn nhầm resolver.
- `budget_applied` và `budget_applied_per_level` trong `eval.json` ghi **F yêu cầu**, không phải ngân sách hiệu lực sau cap `alpha`; không dùng để suy FP/ngày thực tế.

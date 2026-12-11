# Bộ model public D1–D7

Artifact `models-public/` được build ngày 2026-12-11 bằng `ndr public-train` từ
`configs/public/D1..D7.json` trên `data/runs-v3`. Do report split D2 có run IoT-23
1.9 GB vượt guard bộ nhớ 7 GB khi build cả bảy detector trong một tiến trình, mỗi
detector được build riêng bằng `--detectors Dx` rồi ghép thành cây cuối;
`MANIFEST.json`, `public-eval.json` và `SHA256SUMS` được sinh lại trên cây đã ghép. Mỗi detector có một model, một
calibration public theo ngân sách FP/ngày ghi trong metadata, card và metric report
split tương ứng trong `audits/<Dx>.md`. **Ngưỡng trong artifact chỉ là calibration
public**: trước khi triển khai phải chạy `ndr recalibrate` trên benign của mạng đích.

## 1. Nguồn và QC

| Dataset | Môi trường | Vai trò | QC | Citation |
|---|---|---|---|---|
| CIC-IDS-2017 (Mon/Tue/Fri) | Windows/DC testbed | Benign chung D1/D3/D4/D5/D7; attack dev D3; benign report D4/D6 | Block benign pass; Friday download là 10 bản sao một cửa sổ (`duplicate_capture`), chỉ dùng một run report | Sharafaldin, Habibi Lashkari, Ghorbani, ICISSP 2018 |
| IoT-23 | IoT honeypot | Benign baseline D1/D2/D5; attack C&C/HeartBeat/scan | Benign 60-1, 21-1-b-2 không tạo window; honeypot `hue` fail coverage; attack > 6 h cắt còn 6 h | Garcia, Parmisano, Erquiaga, *Sensors* 2020 |
| CTU-13 | Botnet lab | Attack-only D1/D5 report | Không có benign cùng môi trường; chỉ dùng report/robustness | Garcia et al., *Computers & Security* 2014 |
| UWF-ZeekData24 | University | Benign D1/D2, conn-only | Pass; scan thưa, không có log khác conn | Elam et al., *Data* 2025 |
| CSE-CIC-IDS2018 | Cloud testbed | Attack SSH brute D3 report | Pass; attack-only | UNB CIC, 2018 |
| dns-tunnel-2023 / university-2016 | University | D7 môi trường thứ hai: 4 benign + 27 attack | Pass; single-class theo detector | Stratosphere IPS |
| GraphTunnel | Lab tunnel corpus | D7 train/report; `wildcard` hard negative | Normal fail `distinct_ts:dns`/`dns_split`/coverage; tunnel pass; wildcard chỉ đánh giá | GraphTunnel dataset |
| OTRF Security-Datasets (APT29) | Windows lateral emulation | D6 attack dev/report | Attack-only, nhãn tự gán theo timeline; `psremoting` không tạo window | OTRF |
| Malware-Traffic-Analysis | Malware lab | D4 attack dev/report | Chỉ replay PCAP trong VM cô lập; không giải nén/exec payload | malware-traffic-analysis.net |

`CIC-Bell-DNS-EXF-2021` bị chặn truy cập nên không dùng. Nhãn CIC-IDS-2017 dùng bản
sửa của Engelen et al. (2021); block benign loại mọi nhãn attack trong CSV. Mỗi nguồn
mới là single-class theo detector, nên LOSO giữ nguyên cả nguồn làm fold. Xem
[`07-dataset-sources.md`](./07-dataset-sources.md) cho lệnh prep/QC.

## 2. Scorer và lý do chọn

Quy tắc §6.4: chỉ dùng scorer học nếu environment probe ≤ 0.75 trên feature set của
nó, thắng heuristic trên nguồn/family giữ lại ở cùng ngân sách, và lợi thế không chỉ do
volume. Bảng đầy đủ (probe theo feature set, LOFO/LOSO, no-volume) nằm trong
`audits/D*.md`.

| Detector | Model public | Scorer | Probe | Held-out vs heuristic | No-volume | Kết luận |
|---|---|---|---|---|---|---|
| D1 | `anomaly_iforest` | iforest + conformal | raw 0.987 → fail | Không có heuristic arm | – | Corroboration-only; không thay model lab |
| D2 | `scan_heuristic` | heuristic v2 (TRW) | raw 0.990, behavioral 0.989, env-norm 0.847, no-vol 0.852 → fail | LOFO PR 0.894 vs 0.884; LOSO 0.577 vs 0.011 | `not_volume_only` | Heuristic |
| D3 | `brute_heuristic` | heuristic + guard | Không chạy được (1 môi trường benign) | LOFO bằng nhau (PR 1.000, recall 0.75) | Bằng nhau | Heuristic |
| D4 | `malware_heuristic` | heuristic + guard | Không chạy được (1 môi trường benign) | LOFO learned PR 1.000 vs 0.641 nhưng là tách môi trường | `not_volume_only` | Heuristic |
| D5 | `beaconing_heuristic` | heuristic RITA + allowlist (1 component) | > 0.75 ở cả hai mức → fail | Confirmed: heuristic PR 0.348/recall 0.258 vs learned 0.270/0.129, FPR 0 vs 1.26% | Không phải nguồn lợi thế | Heuristic |
| D6 | `lateral_rule` | heuristic rule chain | Không chạy được (1 môi trường benign) | LOFO PR 1.000 vs 0.947, recall 0.730 vs 0.739 | `not_volume_only` (chỉ cho learned) | Heuristic rule |
| D7 | `dns_tunnel_heuristic` | heuristic lexical/volume | 0.872–0.981 → fail | LOFO PR cao hơn nhưng FPR 2.33% vs 1.69%, recall bằng | Không phải nguồn lợi thế | Heuristic |

D5 public dùng một component heuristic (không iforest/novelty) vì calibration public
không đủ độ phân giải cho novelty và Bonferroni `m = 3` chỉ tăng floor mà không thêm
detection; scorecard ba thành phần vẫn là mặc định cho lab. D3 public dùng
`min_events = 1` để có calibration nhưng guard `auth_fail_count ≥ 5` quyết định alert.
D7 có nhánh lgbm lexical cho lab; model public là heuristic.

## 3. Metric report split (từ `public-eval.json`)

Report split của từng config được đo lại trên code cuối; đây là số liệu chuẩn của
artifact (CI 95%: Wilson cho recall, Poisson cho FP/ngày). Report run không được dùng
cho bất kỳ lựa chọn feature/model/ngưỡng nào.

| Detector | Model | Report days | Run recall (95% CI) | Alert FP/ngày (95% CI) | Ngân sách |
|---|---|---:|---|---:|---:|
| D1 | `anomaly_iforest` | 1.790 | 0/11 = 0.000 (0.000–0.259) | 0 = 0.00 (0.00–2.06) | 5.0/ngày |
| D2 | `scan_heuristic` | 1.790 | 3/3 = 1.000 (0.438–1.000) | 2 = 1.12 (0.14–4.04) | 24.0/ngày |
| D3 | `brute_heuristic` | 0.155 | 3/3 = 1.000 (0.438–1.000) | 0 = 0.00 (0.00–23.82) | 24.0/ngày |
| D4 | `malware_heuristic` | 0.198 | 28/32 = 0.875 (0.719–0.950) | 5 = 25.25 (8.20–58.92) | 24.0/ngày |
| D5 | `beaconing_heuristic` | 0.155 | 10/20 = 0.500 (0.299–0.701) | 11 = 71.03 (35.46–127.09) | 24.0/ngày |
| D6 | `lateral_rule` | 0.198 | 15/20 = 0.750 (0.531–0.888) | 0 = 0.00 (0.00–18.63) | 24.0/ngày |
| D7 | `dns_tunnel_heuristic` | 0.322 | 51/51 = 1.000 (0.930–1.000) | 212 = 659.30 (573.54–754.28) | 24.0/ngày |

Đọc bảng theo alert-level sau D8 dedup. **D1** không nằm trong `ALERT_RULES`
(corroboration-only) nên `public-eval` đếm 0 alert; audit D1 đo detection window trực
tiếp (6/11 run). **D5** cộng cả hai mức cửa sổ (900 s + 3600 s) sau dedup, nên
alert-level cao hơn từng bảng per-level trong audit; ngân sách 24/ngày áp cho mỗi mức.
**D7** gồm 3 block CIC + 4 run university benign: toàn bộ FP đến từ resolver/forwarder
của university, không phải tunneling; CIC-only vẫn 0 FP. Chi tiết theo variant:

- D2: `iot23-mirai-c_c-partofahorizontalportscan` 1/1, `iot23-mirai-partofahorizontalportscan` 2/2.
- D3: `cse-cic-ids2018-ssh-bruteforce` 1/1, `ftp-patator` 1/1, `ssh-patator` 1/1.
- D4: `ctu13-bot-download` 3/3, `ctu13-neris-download` 21/23, `ctu13-qvod-download` 3/3, `mta` 1/3.
- D5: `cic-bot` 7/12, `ctu13-qvod` 1/1, `iot23-mirai-c_c` 2/6, `iot23-mirai-filedownload` 0/1.
- D6: 15/20; miss `svcctl-query` 0/2, `svcctl-stop` 0/1, `netlogon-exploit` 0/1,
  `purplesharp-ad-playbook` 0/1 (recon/enumeration, không có primitive thực thi).
- D7: 9 family × 51 run đều 1.000, gồm `graph-tunnel` 24/24 và `dns-tunnel-*` 27/27.


## 4. Triển khai

```bash
# 1) Recalibrate trên benign của mạng đích (cùng feature set)
uv run ndr recalibrate \
  --model models-public/<model-key> \
  --runs <benign run dirs của mạng đích> \
  --out models-target/<model-key> \
  --fp-budget <F>

# 2) Infer với model đã recalibrate
uv run ndr infer --runs <run dirs> --models models-target --workdir <out>
```

- `ndr recalibrate` refit calibrator trên benign đích; **D2** còn dựng lại
  `baseline.json` (first-contact/θ0 và known destinations từ một phần ba run benign
  đích đầu, calibration trên phần còn lại; cần **≥ 2 run benign đích**), **D5** dựng
  lại `popularity.json` (allowlist) từ benign đích. Các detector khác giữ baseline
  public.
- Chạy đủ benign trước, kiểm tra `alerts.jsonl`/FP trên benign, rồi mới bật inference
  thường xuyên; D8 dedup alert-level là con số FP/ngày chính thức.
- `models-public/` ghi `calibration_source="public"`; card mỗi model lặp lại cảnh báo
  recalibrate.

## 5. Hạn chế

- **Threshold không transfer**: mọi số report dưới đây là calibration public; FP/ngày
  trên mạng đích chỉ đúng sau `ndr recalibrate`. D1 report FP vượt ngân sách ~4× là ví
  dụ; D2/D4/D7 cũng ghi nhận threshold chuyển giữa thời gian/môi trường không bảo toàn.
- **D1** chỉ corroboration: probe fail, audit detection 6/11 run (window recall 0.009)
  và 20.50 FP/ngày; `public-eval` alert-level bằng 0 vì D1 không nằm trong `ALERT_RULES`.
  Không dùng làm `base` hay claim năng lực triển khai.
- **D2** recall report 1.000 chỉ đúng family Mirai (IoT-23 48/49); artifact cuối 3/3,
  1.12 FP/ngày trên 1.790 ngày benign. Không có masscan/zmap, scan chậm, scan phân tán;
  TRW live chỉ có lookback 4 200 s.
- **D3** calibration suy biến: benign CIC có 0 failed auth; artifact cuối 3/3 run nhưng
  FP/recall do guard `auth_fail_count ≥ 5` quyết định, 0 FP/ngày với CI 0–23.82. Cần
  benign đích có auth thật để calibrate.
- **D4** FP/ngày bị giới hạn bởi calibration (block calibration không có executable
  benign): 25.25 FP/ngày, CI 8.20–58.92; recall report 0.875, miss các run không có
  HTTP. HTTPS không giải mã thì mù.
- **D5** recall report 0.500 (10/20 union hai mức) và alert-level 71.03 FP/ngày (CI
  35.46–127.09), vượt budget 24/ngày khi cộng hai mức; CIC bot không beacon đều, IoT
  benign thưa. Allowlist theo port có thể bỏ sót C2 trên port dịch vụ; popularity
  evasion bằng hạ tầng dùng chung.
- **D6** FP 0/ngày (CI 0–18.63) là guard-limited: benign CIC không có chuỗi admin hợp
  lệ (SCCM/PDQ/backup) nên chưa kiểm chứng precision; recall 0.750, miss reconnaissance
  và enumeration không có primitive thực thi.
- **D7** recall 1.000 trên 9 family attack (51/51), nhưng alert-level benign là 659.30
  FP/ngày (212 alert, CI 573.54–754.28) và window-level university 84 852 alert-window/
  ngày (14 144 window, chủ yếu resolver/forwarder) — cross-environment FP thật; wildcard
  benign vẫn bật 19.8% window. Cần loại resolver/forwarder và recalibrate trên benign
  đích.
- Nguồn public single-class theo detector; attack-only (CTU-13, OTRF, MTA,
  CSE-CIC-IDS2018) không đo được FPR tại chỗ. Chưa có benign PVE để kiểm chứng ngoài
  phân bố.
- Đã quan sát một lần lỗi UTF-8 thoáng qua khi đọc log dưới áp lực bộ nhớ (file trên
  đĩa còn nguyên, nghi bit flip lúc đọc). Reader hiện báo đúng `file:dòng` thay vì
  decode lenient; khuyến nghị thêm `sha256` từng file log vào QC dataset (đã có trong
  output `ndr dataset-qc`) và so lại sau copy/mount.

## 6. Việc còn lại

1. Thu benign PVE lab **≥ 7 ngày** liên tục + attack chồng lên benign cùng môi trường;
   dùng làm target calibration (`ndr recalibrate`) và report độc lập.
2. Kiểm chứng môi trường thứ hai (IoT/university) cho D2/D4/D5/D6/D7 sau recalibrate.
3. Bổ sung hard negative doanh nghiệp (SCCM/PDQ/backup cho D6, installer/executable
   benign cho D4) và benign DNS không có resolver/forwarder cho D7.
4. Đo alert-level FP/ngày sau D8 dedup trên benign đích; chỉ khi đó mới chốt ngưỡng
   triển khai.

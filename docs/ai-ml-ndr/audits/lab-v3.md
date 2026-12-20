# Lab-v3 — huấn luyện và đánh giá trên lab PVE

> Audit của pipeline lai trước khi tách lớp. Các artifact và quyết định fallback mô tả ở đây không dùng làm gói triển khai cho [thiết kế ba lớp](../../superpowers/specs/2026-12-21-ndr-three-layer-design.md).

Trạng thái: **hoàn tất** (corpus đóng 9 ngày 2026-12-12 → 2026-12-20; split, train và hai lượt eval đã chạy trên máy trạm; probe benign VMware chưa đo vì chưa có dữ liệu VMware).
Mọi con số trong tài liệu này lấy từ artefact, không chép tay:

- `data/lab-v3/splits.json` — split theo detector do `ndr split-v3` sinh.
- `models-lab-v3/<detector>/metadata.json` — phiên bản feature, ngưỡng, alpha, cửa sổ hiệu chuẩn.
- `data/lab-v3/eval/eval.json` — 5 nhánh ở ngân sách mặc định (F = 1/ngày).
- `data/lab-v3/eval/eval-matched.json` — 5 nhánh ở cùng FP/ngày với nhánh script Zeek.

## 1. Corpus

| Hạng mục | Giá trị |
|---|---|
| Ngày train | 2026-12-12, 2026-12-13, 2026-12-19 (day 1, 2, 8) |
| Ngày calibration | 2026-12-14, 2026-12-15, 2026-12-16, 2026-12-20 (day 3–5, 9; không tấn công) |
| Ngày report | 2026-12-17, 2026-12-18 (day 6–7) |
| Tổng run | 949 (859 benign, 90 attack) trên 9 ngày; 0 duplicate capture |
| Số run benign | 859: train 275, calibration 405 (4 ngày, 16,875 ngày quan sát), report 179 (2 ngày, 7,46 ngày quan sát) |
| Số run tấn công train / report | train 49 (9 + 20 + 20 trên ngày 12, 13, 19); report 41 (17 + 24 trên ngày 17, 18) |
| Số run theo detector D2–D7 | train: 10 attack + 275 benign (D7: 9 attack + 275 benign); calibration: 405 benign; report attack: D2 7, D3 10, D5 4, D6 14, D7 6 |
| Biến thể report | nmap_horizontal, success_after_fail, beacon_https, smb_valid_account, dns_slow (+ masscan, hydra_ftp, spray, smbexec, wmiexec, atexec, dnscat2) |
| Run bị loại | Ngày 12: `iodine` lỗi thiếu `/dev/net/tun` (không ghi nhãn, cửa sổ bị cách ly khỏi benign). Ngày 17: 5 run lỗi pre-fix (2 `success_after_fail`, 2 `dnscat2`, 1 `masscan`) không ghi nhãn, không tính là miss; 2 nhãn D6 cũ bị cách ly. Tổng 90 nhãn attack khớp 90 run attack trong corpus. |
| QC cấu trúc | 576/949 run có cờ cấu trúc (`window_coverage` 359, `distinct_ts:eve` 258, `internal_gap` 106, `attack_peer_contact` 32); không phải run lỗi, không loại khỏi train/eval |

Lệnh tái lập:

```bash
uv run ndr split-v3 --runs data/lab-v3 --variants configs/lab-v3-splits.json \
  --out data/lab-v3/splits.json --train-days 1-2,8 --calibration-days 3-5,9 --report-days 6-7
uv run ndr lab-train --runs data/lab-v3 --splits data/lab-v3/splits.json --out models-lab-v3
uv run ndr lab-eval --runs data/lab-v3 --splits configs/lab-v3-splits.json --models models-lab-v3 \
  --compare --out data/lab-v3/eval/eval.json
uv run ndr lab-eval --runs data/lab-v3 --splits configs/lab-v3-splits.json --models models-lab-v3 \
  --compare --match-budget --out data/lab-v3/eval/eval-matched.json
```

## 2. Model đã chọn

| Detector | Bộ chấm | Lý do | Probe AUC | Ghi chú |
|---|---|---|---|---|
| D1 anomaly | `anomaly_iforest` | chỉ bổ trợ (spec §5.5); không chấm trong eval 5 nhánh | chưa đo (không có benign VMware) | `iforest`; v0.3.1; α 0,005064; 16 661 cửa sổ / 16,875 ngày; F = 5/ngày |
| D2 scan | `scan_heuristic` (`supervised+iforest`; tên cũ của module train, không phải bộ chấm heuristic) | train được; **không giữ LightGBM** (không thắng baseline trên `nmap_horizontal`; §5) | chưa đo | v0.8.0; m = 2; α 0,002053; 8 220 cửa sổ benign; `min_events` 10; `calibration_source=lab` |
| D3 brute | `brute_heuristic` (`supervised+iforest`) | train được; **không giữ LightGBM** (bằng heuristic 2/2 trên `success_after_fail`; §5) | chưa đo | v0.9.0; m = 2; α 0,01 (chạm cap); 805 cửa sổ benign; `min_events` 1; `calibration_source=lab` |
| D5 beacon | `beaconing_heuristic` (`supervised+iforest`, hai mức `suspicion`/`confirmed`) | train được; **tạm giữ LightGBM** (thắng heuristic trên `beacon_https`; chờ probe VMware; §5) | chưa đo | v0.7.0; `suspicion` 35 667 cửa sổ / α 0,000473, `confirmed` 75 679 cửa sổ / α 0,000223 (cả hai guard-eligible); `min_events` 8; `calibration_source=lab` |
| D6 lateral | `lateral_rule` (`supervised+iforest`) | train được; **tạm giữ LightGBM** (thắng heuristic trên `smb_valid_account`; chờ probe VMware; §5) | chưa đo | v0.10.0; m = 2; α 0,002827; 5 970 cửa sổ benign; `min_events` 3; `calibration_source=lab`; xem caveat ngày 12–13/19 ở §4 |
| D7 DNS | `dns_tunnel_heuristic` (`supervised+iforest`) | train được; **không giữ LightGBM** (bằng heuristic 4/4 trên `dns_slow`; §5) | chưa đo | v0.7.0; m = 2; α 0,002033; 8 300/105 349 cửa sổ qua guard; `min_events` 3; `calibration_source=lab`; resolver bị loại khỏi entity |

Tên model `scan_heuristic`, `brute_heuristic`, `beaconing_heuristic`, `lateral_rule`, `dns_tunnel_heuristic` là tên cũ còn sót lại của module huấn luyện; bộ chấm thực tế của cả 5 detector là hai thành phần `supervised+iforest` (LightGBM + Isolation Forest) với ngưỡng conformal — `heuristic` trong tài liệu này chỉ là nhánh baseline dùng để so sánh, không phải bộ chấm của model lab.

Tất cả 6 detector đều train thành công (`MANIFEST.json` không có mục `skipped`; `eval.json#skipped` rỗng). File trong mỗi model dir:

- D1: `baseline.json`, `calibration.npz`, `metadata.json`, `model.joblib` (metadata D1 để `calibration_source=null`; phải `ndr recalibrate` trên benign đích trước khi stream nạp).
- D2/D3/D6: `baseline.json` (D6: `lateral_baseline.json`), `calibration_supervised.npz`, `calibration_iforest.npz`, `supervised.joblib`, `iforest.joblib`, `metadata.json`.
- D5: hai mức `suspicion`/`confirmed` — `supervised_<mức>.joblib`, `iforest_<mức>.joblib`, `calibration_<mức>_{supervised,iforest,heuristic}.npz`, `baseline.json`, `metadata.json`.
- D7: `dns_baseline.json`, `calibration_{heuristic,supervised,iforest}.npz`, `supervised.joblib`, `iforest.joblib`, `metadata.json`.
- Gốc `models-lab-v3/`: `MANIFEST.json`, `SHA256SUMS`, `cards/*.md`. Số feature: D1 11, D2 53, D3 46, D5 76, D6 55, D7 61.

Điều kiện giữ LightGBM (spec §5.4): probe ≤ 0.75, thắng baseline ở cùng FP/ngày trên biến thể né ngưỡng, và không chỉ dựa vào volume. **Probe chưa đo** vì chưa thu benign VMware; ablation hiện có trong harness là `full_no_layer0` (bỏ `l0_*`), chưa có ablation bỏ feature lưu lượng. Vì vậy mọi quyết định giữ LightGBM dưới đây là tạm thời trên PVE.

## 3. Kết quả trên report split

Ngân sách mặc định (F = 1/ngày, mỗi mức của D5), sau D8 — số của nhánh `full` từ `eval.json`; recall từng detector tổng hợp từ `recall_by_variant`, FP/ngày từ `detector_fp_per_day` (CI Poisson cho 0 alert là 0–0,495; riêng D7 2 alert là 0,032–0,969):

| Detector | Model | Recall run (CI) | Recall biến thể thường | Recall biến thể né ngưỡng | FP/ngày (CI) | MTTD |
|---|---|---|---|---|---|---|
| D1 | `anomaly_iforest` | — | — | — | — | — |
| D2 | `scan_heuristic` | 3/7 = 0,429 (0,158–0,750) | 3/3 = 1,000 (0,439–1,000) `masscan` | 0/4 = 0,000 (0,000–0,490) `nmap_horizontal` | 0,000 (0,000–0,495) | — |
| D3 | `brute_heuristic` | 10/10 = 1,000 (0,722–1,000) | 8/8 = 1,000 (0,676–1,000) `hydra_ftp`, `spray` | 2/2 = 1,000 (0,342–1,000) `success_after_fail` | 0,000 (0,000–0,495) | — |
| D5 | `beaconing_heuristic` | 4/4 = 1,000 (0,510–1,000) | — (không có biến thể thường trong report) | 4/4 = 1,000 (0,510–1,000) `beacon_https` | 0,000 (0,000–0,495) | — |
| D6 | `lateral_rule` | 9/14 = 0,643 (0,388–0,837) | 6/10 = 0,600 (0,313–0,832) `smbexec`, `wmiexec`, `atexec` | 3/4 = 0,750 (0,301–0,954) `smb_valid_account` | 0,000 (0,000–0,495) | — |
| D7 | `dns_tunnel_heuristic` | 6/6 = 1,000 (0,610–1,000) | 2/2 = 1,000 (0,342–1,000) `dnscat2` | 4/4 = 1,000 (0,510–1,000) `dns_slow` | 0,268 (0,032–0,969) | — |

- D1 là corroboration-only, không nằm trong 5 nhánh `--compare` nên không có recall/FP/MTTD trong `eval.json`.
- MTTD chỉ có theo nhánh (trung vị giây): `full` 64,96 (plain 57,14; evasive 102,02), `zeek_script` 18,36, `heuristic` 50,00, `iforest_only` 64,45; `suricata` 1,44; `full_no_layer0` 64,96.
- Resolver bị loại (`excluded_resolver`): `zeek_script` 3, `suricata` 19, các nhánh model 0.

Cùng ngân sách với nhánh script Zeek (`eval-matched.json`): Zeek 0 FP/ngày trên 179 run benign nên `match_budget_zero_fp=true`, mọi detector dùng F = 1 (`zero_fp` cho D2/D3/D5/D7, `no_zeek_arm` cho D6); các nhánh `zeek_script`, `suricata`, `heuristic`, `iforest_only`, `full` cho số y hệt lượt mặc định. `full_no_layer0` khác FP do refit ablation (xem ghi chú).

| Nhánh | Recall né ngưỡng | Recall thường | FP/ngày |
|---|---|---|---|
| `zeek_script` | 0/18 = 0,000 (0,000–0,176) | 9/23 = 0,391 (0,222–0,592) | 0,000 (0,000–0,495) |
| `suricata` | 4/18 = 0,222 (0,090–0,452) | 8/23 = 0,348 (0,188–0,551) | 1976,447 (1944,668–2008,615) |
| `heuristic` | 8/18 = 0,444 (0,246–0,663) | 18/23 = 0,783 (0,581–0,903) | 2,682 (1,638–4,141) |
| `iforest_only` | 8/18 = 0,444 (0,246–0,663) | 12/23 = 0,522 (0,330–0,708) | 0,402 (0,083–1,176) |
| `full` | 13/18 = 0,722 (0,491–0,875) | 19/23 = 0,826 (0,629–0,930) | 0,268 (0,032–0,969) |
| `full_no_layer0` | 13/18 = 0,722 (0,491–0,875) | 19/23 = 0,826 (0,629–0,930) | 0,134 (0,003–0,747) |

Đọc bảng: `full` là model ship (hai thành phần gộp p-value, `min(p) ≤ α/2`); `full_no_layer0` bỏ toàn bộ feature `l0_*` để thấy model có phụ thuộc vào notice của teammate hay không. Ablation không làm mất recall (cùng 32/41, 13/18 evasive, mọi biến thể giống hệt); FP của `full_no_layer0` khác giữa hai lượt (0,268 trong `eval.json`, 0,134 trong `eval-matched.json`, D7 5 → 1 alert benign) do refit ablation không tất định — recall/MTTD và kết luận không đổi. FP/ngày theo rule của `full`: `NDR-ML-SCAN-001` 0,000, `NDR-ML-BRUTE-001` 0,000, `NDR-ML-BEACON-001` 0,000, `NDR-ML-DNS-001` 0,268; D6 không có alert benign (0,000).

Biến thể né ngưỡng theo nhánh (`eval.json`, `recall_by_variant`):

| Biến thể | Zeek | Suricata | Heuristic | IForest | Full | Full no layer0 |
|---|---|---|---|---|---|---|
| D2 `nmap_horizontal` | 0/4 | 0/4 | 0/4 | 0/4 | 0/4 | 0/4 |
| D3 `success_after_fail` | 0/2 | 0/2 | 2/2 | 2/2 | 2/2 | 2/2 |
| D5 `beacon_https` | 0/4 | 0/4 | 1/4 | 1/4 | 4/4 | 4/4 |
| D6 `smb_valid_account` | 0/4 | 4/4 | 1/4 | 1/4 | 3/4 | 3/4 |
| D7 `dns_slow` | 0/4 | 0/4 | 4/4 | 4/4 | 4/4 | 4/4 |

## 4. Giới hạn

- Chỉ một môi trường train (lab PVE); chưa có benign VMware nên probe §5.4 chưa đo. Mọi ngưỡng phải được `ndr recalibrate` lại trên benign của mạng đích trước khi dùng.
- Cỡ mẫu report nhỏ: mỗi biến thể 2 run/ngày (thực tế 1–4 run/biến thể, tổng 41 run), CI rất rộng; không kết luận quá mức từ khác biệt nhỏ.
- Ngày 17 mất 5 run lỗi pre-fix (2 `success_after_fail`, 2 `dnscat2`, 1 `masscan`) — không ghi nhãn, không tính là miss; 2 nhãn D6 cũ của ngày 17 bị cách ly khi sửa lỗi.
- D6: ngày train 12–12/12–13 `psexec`/`smb_slow` chạy trước khi cấp quyền admin cho `labuser` (chỉ tới bước xác thực); thực thi thật có ở ngày 19 (train) và ngày 17–18 (report). Calibration D6 có 5 970 cửa sổ benign trên 4 ngày calibration.
- Ngày 14–15 traffic benign từ victim/service bị thiếu một phần do CT outage; profile benign được làm giàu (hard negative) từ ngày 13/14.
- D5: report chỉ có biến thể né ngưỡng `beacon_https`; recall biến thể thường của D5 không đo được trên report day.
- D7: resolver nội bộ `10.77.0.30` bị loại khỏi entity; nhánh Zeek/Suricata loại alert từ resolver (`excluded_resolver` 3/19), nhánh model không phát alert resolver nào (0).
- Nhãn tấn công lấy từ runner, không từ DPI; run lỗi bị loại khỏi corpus (không tính là miss).
- Ablation trong harness chỉ bỏ `l0_*`; chưa có ablation bỏ feature lưu lượng nên tiêu chí "không chỉ volume" chưa kiểm chứng.
- Chưa có phản hồi analyst nên trọng số D8 là cố định, không học.
- `budget_applied`/`budget_applied_per_level` ghi F yêu cầu, không phải ngân sách hiệu lực sau cap `alpha`.

## 5. Quyết định

Điều kiện §5.4 cần đủ cả ba: (1) probe ≤ 0,75, (2) thắng Zeek và heuristic ở cùng FP/ngày trên biến thể né ngưỡng, (3) ablation không mất lợi thế. Trên PVE, điều kiện (1) chưa đo (không có benign VMware) và ablation volume chưa có; chỉ điều kiện (2) và ablation `l0_*` đo được. Vì vậy chỉ D1 (không phải LightGBM) là giữ chắc; D5/D6 đủ điều kiện đo được nên **tạm giữ**, D2/D3/D7 **lùi** ngay. Quyết định giữ cuối cùng phụ thuộc probe VMware và ablation volume.

| Detector | Quyết định | Số đã dùng | Artefact |
|---|---|---|---|
| D1 | Giữ `anomaly_iforest` (chỉ bổ trợ) | Không chấm trong 5 nhánh; 16 661 cửa sổ calibration, α 0,005064, F = 5/ngày | `models-lab-v3/anomaly/metadata.json`; `models-lab-v3/MANIFEST.json` |
| D2 | Lùi khỏi LightGBM, chạy Isolation Forest + lớp 0 (§5.4) | `nmap_horizontal`: full 0/4 = Zeek 0/4 = heuristic 0/4 = iforest 0/4 (không thắng); plain `masscan` 3/3; FP D2 0,000; `full_no_layer0` 0/4 | `data/lab-v3/eval/eval.json#arms.full.recall_by_variant`; `.../eval-matched.json`; `models-lab-v3/scan/metadata.json` |
| D3 | Lùi khỏi LightGBM, chạy Isolation Forest + lớp 0 (§5.4; iforest-only mất `spray` 0/4) | `success_after_fail`: full 2/2 = heuristic 2/2 = iforest 2/2 > Zeek 0/2 (không thắng heuristic); plain 8/8 = heuristic 8/8, iforest 4/8; FP D3 0,000; `full_no_layer0` 2/2 | `eval.json`; `models-lab-v3/brute/metadata.json` |
| D5 | Tạm giữ LightGBM (chờ probe VMware) | `beacon_https`: full 4/4 > heuristic 1/4 = iforest 1/4 > Zeek 0/4; `full_no_layer0` 4/4; plain không có trong report; FP D5 0,000 | `eval.json`; `eval-matched.json`; `models-lab-v3/beacon/metadata.json` |
| D6 | Tạm giữ LightGBM (chờ probe VMware) | `smb_valid_account`: full 3/4 > heuristic 1/4 = iforest 1/4 > Zeek 0/4; plain 6/10 vs heuristic 5/10; `full_no_layer0` 3/4; FP D6 0,000; caveat train ngày 12–13 | `eval.json`; `eval-matched.json`; `models-lab-v3/lateral/metadata.json` |
| D7 | Lùi khỏi LightGBM, chạy Isolation Forest + lớp 0 (§5.4; iforest-only cùng recall nhưng FP cao hơn) | `dns_slow`: full 4/4 = heuristic 4/4 = iforest 4/4 > Zeek 0/4 (không thắng heuristic); plain `dnscat2` 2/2 cả ba; FP D7 full 0,268 (2 alert) vs heuristic 0,536 (4) vs iforest 1,341 (10); `full_no_layer0` 4/4 | `eval.json`; `eval-matched.json`; `models-lab-v3/dns/metadata.json` |

Nếu probe VMware cho ROC-AUC > 0,75 hoặc ablation volume cho thấy lợi thế mất đi, D5/D6 cũng lùi khỏi LightGBM, chạy Isolation Forest + lớp 0 theo §5.4. Heuristic chỉ là nhánh baseline để so sánh, không phải detector thay thế.

Lưu ý đóng gói: các thư mục `models-lab-v3/<detector>` hiện vẫn chứa đủ hai thành phần cho cả 5 detector (`scorer=supervised+iforest`). Quyết định lùi của D2/D3/D7 (và của D5/D6 nếu probe/ablation sau này không đạt) phải được áp dụng khi đóng gói model trước khi triển khai — bỏ/tắt thành phần supervised để detector chỉ chạy Isolation Forest + lớp 0 — vì worker hiện nạp theo `metadata.scorer` và sẽ dùng cả LightGBM nếu thư mục còn đủ thành phần.

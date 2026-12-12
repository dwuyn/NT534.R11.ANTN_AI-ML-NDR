# Lab-v3 — huấn luyện và đánh giá trên lab PVE

Trạng thái: **đang thu dữ liệu**. Corpus đóng sau lượt xử lý ngày 2026-12-18 (chạy 01:10 ngày 2026-12-19, giờ +07).
Mọi con số trong tài liệu này phải được điền từ artefact, không chép tay:

- `data/lab-v3/splits.json` — split theo detector do `ndr split-v3` sinh.
- `models-lab-v3/<detector>/metadata.json` — phiên bản feature, ngưỡng, alpha, cửa sổ hiệu chuẩn.
- `data/lab-v3/eval/eval.json` — 5 nhánh ở ngân sách mặc định (F = 1/ngày).
- `data/lab-v3/eval/eval-matched.json` — 5 nhánh ở cùng FP/ngày với nhánh script Zeek.

## 1. Corpus

| Hạng mục | Giá trị |
|---|---|
| Ngày train | 2026-12-12, 2026-12-13 |
| Ngày calibration | 2026-12-14 → 2026-12-16 (không tấn công) |
| Ngày report | 2026-12-17, 2026-12-18 |
| Số run benign | `TBD(qc.json#/runs)` |
| Số run tấn công train / report | `TBD(splits.json#/…)` |
| Biến thể report | nmap_horizontal, success_after_fail, beacon_https, smb_valid_account, dns_slow (+ masscan, hydra_ftp, spray, smbexec, wmiexec, atexec, dnscat2) |
| Run bị loại | vd. `iodine` ngày 1 (thiếu `/dev/net/tun` trên CT 201 — đã sửa), ghi rõ trong log |

Lệnh tái lập:

```bash
uv run ndr split-v3 --runs data/lab-v3 --variants configs/lab-v3-splits.json --out data/lab-v3/splits.json
uv run ndr lab-train --runs data/lab-v3 --splits data/lab-v3/splits.json --out models-lab-v3
uv run ndr lab-eval --runs data/lab-v3 --splits data/lab-v3/splits.json --models models-lab-v3 \
  --compare --out data/lab-v3/eval/eval.json
uv run ndr lab-eval --runs data/lab-v3 --splits data/lab-v3/splits.json --models models-lab-v3 \
  --compare --match-budget --out data/lab-v3/eval/eval-matched.json
```

## 2. Model đã chọn

| Detector | Bộ chấm | Lý do | Probe AUC | Ghi chú |
|---|---|---|---|---|
| D1 anomaly | `anomaly_iforest` | `TBD(eval.json#/probe)` | `TBD` | chỉ bổ trợ |
| D2 scan | `TBD` | `TBD` | `TBD` | |
| D3 brute | `TBD` | `TBD` | `TBD` | |
| D5 beacon | `TBD` (hai mức suspicion/confirmed) | `TBD` | `TBD` | |
| D6 lateral | `TBD` | `TBD` | `TBD` | |
| D7 DNS | `TBD` | `TBD` | `TBD` | resolver bị loại khỏi entity |

Điều kiện giữ LightGBM (spec §5.4): probe ≤ 0.75, thắng baseline ở cùng FP/ngày trên biến thể né ngưỡng, và không chỉ dựa vào volume.

## 3. Kết quả trên report split

Ngân sách mặc định (F = 1/ngày, mỗi mức của D5), sau D8:

| Detector | Model | Recall run (CI) | Recall biến thể thường | Recall biến thể né ngưỡng | FP/ngày (CI) | MTTD |
|---|---|---|---|---|---|---|
| D1 | | `TBD` | `TBD` | `TBD` | `TBD` | `TBD` |
| D2 | | `TBD` | `TBD` | `TBD` | `TBD` | `TBD` |
| D3 | | `TBD` | `TBD` | `TBD` | `TBD` | `TBD` |
| D5 | | `TBD` | — | `TBD` | `TBD` | `TBD` |
| D6 | | `TBD` | `TBD` | `TBD` | `TBD` | `TBD` |
| D7 | | `TBD` | `TBD` | `TBD` | `TBD` | `TBD` |

Cùng ngân sách với nhánh script Zeek (`eval-matched.json`):

| Nhánh | Recall né ngưỡng | Recall thường | FP/ngày |
|---|---|---|---|
| `zeek_script` | `TBD` | `TBD` | `TBD` |
| `suricata` | `TBD` | `TBD` | `TBD` |
| `heuristic` | `TBD` | `TBD` | `TBD` |
| `iforest_only` | `TBD` | `TBD` | `TBD` |
| `full` | `TBD` | `TBD` | `TBD` |
| `full_no_layer0` | `TBD` | `TBD` | `TBD` |

Đọc bảng: `full` là model ship (hai thành phần gộp p-value, `min(p) ≤ α/2`); `full_no_layer0` bỏ toàn bộ feature `l0_*` để thấy model có phụ thuộc vào notice của teammate hay không.

## 4. Giới hạn

- Chỉ một môi trường train (lab PVE). Mọi ngưỡng phải được `ndr recalibrate` lại trên benign của mạng đích trước khi dùng.
- D5: report chỉ có biến thể né ngưỡng `beacon_https`; recall biến thể thường của D5 không đo được trên report day.
- D6: `psexec`/`smbexec` phụ thuộc dịch vụ SMB của Windows eval; một số lần chạy có thể chỉ tới bước xác thực (ghi rõ trong log).
- D7: resolver nội bộ bị loại khỏi entity; nếu resolver sinh notice `DNS_Tunneling`, eval bỏ qua (có đếm `excluded_resolver`).
- Nhãn tấn công lấy từ runner, không từ DPI; biến thể nào chạy lỗi bị loại khỏi corpus (không tính là miss).
- Chưa có phản hồi analyst nên trọng số D8 là cố định, không học.

## 5. Quyết định

`TBD` — với mỗi detector ghi rõ giữ LightGBM hay lùi về Isolation Forest, kèm con số đã dùng để quyết định và đường dẫn artefact.

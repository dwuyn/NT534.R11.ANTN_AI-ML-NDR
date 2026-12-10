# Nguồn dataset cho train dataset-first

Ghi lại input public dùng bởi `ndr dataset-prep`. Dữ liệu tải về đặt dưới `data/datasets/` (gitignore).

| ID | Nguồn | Đường dẫn local | Dùng cho | License / citation |
|---|---|---|---|---|
| UWF | [UWF-ZeekData24](https://datasets.uwf.edu/data/UWF-ZeekData24/csv/) | `data/datasets/uwf/Benign/*.csv`, `data/datasets/uwf/Reconnaissance/*.csv` | D1 benign, D2 reconnaissance (feature dev/robustness) | CC BY; cite Elam et al., *Introducing UWF-ZeekData24*, Data 2025, 10, 59 |
| CIC | [CIC-IDS-2017](https://www.unb.ca/cic/datasets/ids-2017.html) | `data/datasets/cic-ids-2017/*.pcap`, `*.csv` | D3 robustness (Patator), D4 benign HTTP, D5 robustness, D2 fallback | Cite Sharafaldin, Habibi Lashkari, Ghorbani, ICISSP 2018 |
| MTA | [Malware-Traffic-Analysis exercises](https://malware-traffic-analysis.net/training-exercises.html) | `data/datasets/mta/*.pcap` | D4 attack mẫu, feature dev | Theo điều khoản của site; không redistribute malware |
| GraphTunnel | [DNS-Tunnel-Datasets](https://github.com/ggyggy666/DNS-Tunnel-Datasets) | `data/datasets/graph-tunnel/normal/normal/*.pcap`, `tunnel/*.pcap`, `tunnel/*/*.pcap` | D7 pretrain lexical, `unknownTunnel` robustness, `wildcard` hard negative | Cite GraphTunnel paper và dataset |
| D6 | `ndr.synth.lateral.generate_lateral_corpus` | sinh tại `data/runs-v2/d6` | D6 lateral movement | Synthetic; chưa xác minh corpus SMB/DCE-RPC public |

## Nguyên tắc dùng public

Theo spec [09](./09-ml-redesign.md) §6.1, §6.3–6.4:

- Public dùng cho **phát triển feature, robustness với biến thể lạ, D7 pretrain lexical và hard negative**.
- Không dùng public để chọn ngưỡng hay báo cáo FP/ngày; mọi ngưỡng chỉ calibrate trên benign của môi trường mục tiêu.
- Scorer train từ public chỉ được dùng sau 3 kiểm tra §6.4: environment probe, leave-one-source-out, và phải thắng heuristic cùng detector.
- **D3 không có model public**: CIC-IDS-2017 có quá ít window auth benign để calibrate; public chỉ dùng kiểm robustness, threshold D3 lấy từ benign target.

## Yêu cầu CIC-IDS-2017

- Một PCAP Tuesday và một PCAP Friday. Chỉ thêm Monday khi cần D4 benign HTTP fallback.
- CSV flow-label có `Timestamp`, `Label`, `Source IP`, `Destination IP`.
- Nếu một ngày bị chia nhiều PCAP, merge bằng `mergecap` trước `dataset-prep`.

## An toàn

PCAP MTA có thể chứa malware sống. Chỉ xử lý trong VM dataset cô lập, chỉ copy PCAP vào `data/datasets/mta/`, không copy PCAP/mẫu vào image deploy.

## Trạng thái kiểm chứng hiện tại

- `uv run pytest -q` xanh.
- Input thật đã có: UWF CSV (10 MB / 0.6 MB), CIC Tuesday/Friday PCAP (11 GB / 8.3 GB), 11 PCAP MTA, GraphTunnel (234 MB).
- UWF full Parquet tuần chỉ có **conn** (50.444 dòng, 27 cột), không có `ssh/http/files/ssl/smb/dns`; không giải quyết D3/D4/D6/D7.
- `dataset-prep` tạo D1=245, D2=247, D3=4, D4=8, D5=15, D6=158, D7=36 run (theo `data/runs-v3/summary.json`).
- Run CIC là block liên tục ≥ 1 h: benign lấy các đoạn ngoài attack ±15 phút, attack lấy cả khoảng tấn công ±5 phút; D1/D2/D3/D5 không còn slice 5–10 phút.
- `dataset-qc --runs data/runs-v3 --json data/runs-v3/qc.json` ghi QC từng run/nguồn (distinct timestamp, dòng trùng, DNS request/response tách uid, coverage window 300 s). Nguồn vi phạm ngưỡng bị loại khỏi vai trò benign, ghi trong báo cáo.
- QC `data/runs-v3`: CIC sạch (coverage 0.92–0.95, DNS split 0). `graph-tunnel-normal` bị cờ do timestamp DNS sụp (tỷ lệ phân biệt 0.003) và request/response tách uid (0.79); `uwf-benign` (0.41, bucket 10 phút), `mta` (0.00, run một transaction) và corpus D6 synthetic (0.50) bị cờ coverage; không dùng các nguồn này làm benign.
- Run chuẩn bị trước bản sửa dedup không còn hợp lệ: dedup theo `uid` làm mất các dòng DNS/HTTP nhiều transaction trên cùng một `uid`; dùng `data/runs-v3` do `dataset-prep` sinh sau bản sửa (chỉ bỏ event trùng khít).
- `dataset-train` bỏ qua (skip) detector không đủ benign window calibration ở ngân sách production; không tạo model giả. Public chỉ còn vai trò feature/robustness, không có số liệu v2 để báo cáo.
- Image v2 chỉ chứa code; model do `ndr lab-train` sinh theo split manifest và mount lúc chạy. Image v1 `ndr-ml:0.2.0` có model + smoke fixture là artifact lịch sử, không tái lập từ repo.
- Chưa chuyển sang ML VM target, chưa chạy `run-infer.sh` cron, chưa `--export-elk` vì thiếu `ML_HOST` và ELK credentials/CA.

## Artifact của đồ án

- Không commit model: `models/`, `models-lab/`, `artifacts/smoke/` đều gitignore.
- `configs/lab-splits.json` v0 chỉ để smoke pipeline (benign laptop vs attack PVE, D3 lấy từ CIC), chưa dùng để báo cáo.
- Model lab sinh bằng `uv run ndr lab-train --runs data/lab --splits configs/lab-splits.json --out models-lab`; đánh giá bằng `lab-eval` trên đúng tập Report.

## D7 wildcard và unknown-tunnel

Đã tải thêm bộ hard-negative/generalization của GraphTunnel:

```text
data/datasets/graph-tunnel/wildcard/*.pcap          13 PCAP
data/datasets/graph-tunnel/unkownTunnel/**/*.pcap   17 PCAP
```

Kết luận từ v1 (số liệu isotonic cũ đã bỏ):

- `wildcard` làm benign train khiến FP tăng mạnh; chỉ dùng làm hard-negative đánh giá.
- CIC benign giảm FP nhưng bỏ sót nhiều unknown tunnel hơn GraphTunnel normal.
- Mở rộng 11 feature lexical không cải thiện generalization và đã revert.
- D7 v2 = lgbm lexical pretrain public + heuristic, calibrate trên benign DNS của target; chưa production-ready.

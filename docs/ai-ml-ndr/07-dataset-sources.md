# Nguồn dataset cho train dataset-first

Ghi lại input public dùng bởi `ndr dataset-prep`. Dữ liệu tải về đặt dưới `data/datasets/` (gitignore).

| ID | Nguồn | Đường dẫn local | Dùng cho | License / citation |
|---|---|---|---|---|
| UWF | [UWF-ZeekData24](https://datasets.uwf.edu/data/UWF-ZeekData24/csv/) | `data/datasets/uwf/Benign/*.csv`, `data/datasets/uwf/Reconnaissance/*.csv` | D1 benign, D2 reconnaissance (feature dev/robustness) | CC BY; cite Elam et al., *Introducing UWF-ZeekData24*, Data 2025, 10, 59 |
| CIC | [CIC-IDS-2017](https://www.unb.ca/cic/datasets/ids-2017.html) | `data/datasets/cic-ids-2017/*.pcap`, `*.csv` | D3 robustness (Patator), D4 benign HTTP, D5 robustness, D2 fallback | Cite Sharafaldin, Habibi Lashkari, Ghorbani, ICISSP 2018 |
| MTA | [Malware-Traffic-Analysis exercises](https://malware-traffic-analysis.net/training-exercises.html) | `data/datasets/mta/*.pcap` | D4 attack mẫu, feature dev | Theo điều khoản của site; không redistribute malware |
| GraphTunnel | [DNS-Tunnel-Datasets](https://github.com/ggyggy666/DNS-Tunnel-Datasets) | `data/datasets/graph-tunnel/normal/normal/*.pcap`, `tunnel/*.pcap`, `tunnel/*/*.pcap` | D7 pretrain lexical, `unknownTunnel` robustness, `wildcard` hard negative | Cite GraphTunnel paper và dataset |
| D6 | `ndr.synth.lateral.generate_lateral_corpus` | sinh tại `data/runs-v3/d6` | D6 lateral movement | Synthetic; chưa xác minh corpus SMB/DCE-RPC public |

## Nguyên tắc dùng public

Theo spec [09](./09-ml-redesign.md) §6.1, §6.3–6.4:

- Public dùng cho **phát triển feature, robustness với biến thể lạ, D7 pretrain lexical và hard negative**.
- Không dùng public để chọn ngưỡng hay báo cáo FP/ngày; mọi ngưỡng chỉ calibrate trên benign của môi trường mục tiêu.
- Scorer train từ public chỉ được dùng sau 3 kiểm tra §6.4: environment probe, leave-one-source-out, và phải thắng heuristic cùng detector.
- **D3 không có model public**: CIC-IDS-2017 có quá ít window auth benign để calibrate; public chỉ dùng kiểm robustness, threshold D3 lấy từ benign target.

## Yêu cầu CIC-IDS-2017

- PCAP Tuesday, Friday và Monday. Monday là ngày toàn BENIGN và là nguồn block benign CIC dùng chung; PCAP Monday replay một lần vào `raw/monday` rồi xoá (replay được cache).
- CSV flow-label có `Timestamp`, `Label`, `Source IP`, `Destination IP`. Khi chọn block benign, loại **mọi** nhãn khác BENIGN trong CSV của ngày (DDoS, web attack, infiltration, ...), không chỉ nhãn mà detector dựng run.
- Nếu một ngày bị chia nhiều PCAP, merge bằng `mergecap` trước `dataset-prep`.

## An toàn

PCAP MTA có thể chứa malware sống. Chỉ xử lý trong VM dataset cô lập, chỉ copy PCAP vào `data/datasets/mta/`, không copy PCAP/mẫu vào image deploy.

## Trạng thái kiểm chứng hiện tại

- `uv run pytest -q` xanh.
- Input thật đã có: UWF CSV (10 MB / 0.6 MB), CIC Tuesday/Friday PCAP (11 GB / 8.3 GB) + replay Monday trong `raw/monday` (PCAP Monday đã xoá sau replay), 11 PCAP MTA, GraphTunnel (234 MB).
- UWF full Parquet tuần chỉ có **conn** (50.444 dòng, 27 cột), không có `ssh/http/files/ssl/smb/dns`; không giải quyết D3/D4/D6/D7.
- `dataset-prep` tạo D1=252, D2=254, D3=14, D4=18, D5=24, D6=158, D7=48 run (theo `data/runs-v3/summary.json`).
- Run CIC benign là pool gồm **toàn bộ** block sạch (tối thiểu 4) dùng chung cho D1/D3/D4/D5/D7: 8 block Monday (toàn BENIGN, 11:56–20:01 UTC) + 4 block Tuesday (13:45–16:54, 18:26–20:00 UTC); run ID theo thứ tự thời gian để split chia đều sáng/chiều. Attack lấy cả khoảng tấn công ±5 phút; block benign loại mọi nhãn attack trong CSV (kể cả DDoS Friday) với guard 15 phút. D3 yêu cầu ≥ 2 block có auth.
- `dataset-qc --runs data/runs-v3 --json data/runs-v3/qc.json` ghi QC từng run/nguồn, từng loại log: distinct timestamp, dòng trùng khít, DNS request/response tách uid + tỷ lệ row một phía, coverage window 300 s + gap nội bộ. QC còn cờ benign có conn tới attacker/C2 của attack run trùng thời gian cùng source, victim broadcast/network, và capture trùng nội dung (content hash). Ngưỡng đổi bằng `--threshold KEY=VALUE`; nguồn vi phạm bị loại khỏi vai trò benign, ghi trong báo cáo.
- QC `data/runs-v3`: 468 run vật lý/20 role `(source, variant)`; `cic-ids-2017/*` (12 block benign + attack) và `uwf`, `mta` sạch (coverage 1.000, DNS split 0; CIC benign gap nội bộ ≤ 18 s). `graph-tunnel/graph-tunnel-normal` bị cờ `distinct_ts:dns` (0.003–0.005), `dns_split` (0.77–0.79), `internal_gap` (3 run, 1022/1048/6101 s) và coverage (2 run); `graph-tunnel/graph-tunnel` (attack) sạch. 11 biến thể D6 synthetic bị cờ coverage/distinct. Duplicate capture, benign-contamination và broadcast victim = 0.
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

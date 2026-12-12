# Nguồn dataset cho train dataset-first

Ghi lại input public dùng bởi `ndr dataset-prep`. Dữ liệu tải về đặt dưới `data/datasets/` (gitignore).

| ID | Nguồn | Đường dẫn local | Dùng cho | License / citation |
|---|---|---|---|---|
| UWF | [UWF-ZeekData24](https://datasets.uwf.edu/data/UWF-ZeekData24/csv/) | `data/datasets/uwf/Benign/*.csv`, `data/datasets/uwf/Reconnaissance/*.csv` | D1 benign, D2 reconnaissance (feature dev/robustness) | CC BY; cite Elam et al., *Introducing UWF-ZeekData24*, Data 2025, 10, 59 |
| CIC | [CIC-IDS-2017](https://www.unb.ca/cic/datasets/ids-2017.html) | `data/datasets/cic-ids-2017/*.pcap`, `*.csv` | D3 robustness (Patator), D4 benign HTTP, D5 robustness, D2 fallback | Cite Sharafaldin, Habibi Lashkari, Ghorbani, ICISSP 2018 |
| MTA | [Malware-Traffic-Analysis exercises](https://malware-traffic-analysis.net/training-exercises.html) | `data/datasets/mta/*.pcap` | D4 attack mẫu, feature dev | Theo điều khoản của site; không redistribute malware |
| GraphTunnel | [DNS-Tunnel-Datasets](https://github.com/ggyggy666/DNS-Tunnel-Datasets) | `data/datasets/graph-tunnel/normal/normal/*.pcap`, `tunnel/*.pcap`, `tunnel/*/*.pcap` | D7 pretrain lexical, `unknownTunnel` robustness, `wildcard` hard negative | Cite GraphTunnel paper và dataset |
| IoT-23 | [Stratosphere IoT-23](https://www.stratosphereips.org/datasets-iot23) | `data/datasets/iot-23/`, runs `data/runs-v3/iot-23` | D1/D2/D5 benign baseline + C&C/HeartBeat/scan attack | Cite Garcia, Parmisano, Erquiaga, *IoT-23*, Sensors 2020; CC BY |
| CTU-13 | [Stratosphere CTU-13](https://www.stratosphereips.org/datasets-ctu13) | `data/datasets/ctu-13/`, runs `data/runs-v3/ctu-13` | D1/D5 attack-only report; D4 train/report (download) | Cite Garcia et al., *An empirical comparison of botnet detection methods*, C&S 2014 |
| CSE-CIC-IDS2018 | [CSE-CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html) | `data/datasets/cse-cic-ids2018/`, runs `data/runs-v3/cse-cic-ids2018` | D3 SSH brute attack report | Cite CIC/UNB; benign CIC-IDS-2017 là nguồn benign D3 |
| dns-tunnel-2023 | [Stratosphere dns-tunnel-2023 / university-2016](https://www.stratosphereips.org/datasets) | `data/datasets/dns-tunnel-2023/`, runs `data/runs-v3/dns-tunnel-2023` | D7 môi trường thứ hai: benign university + 27 attack, 9 tool | Single-class theo detector → chỉ LOSO/report ngoài môi trường |
| OTRF | [OTRF Security-Datasets APT29](https://github.com/OTRF/Security-Datasets/tree/master/datasets/compound/apt29) | `data/datasets/otrf-lateral/`, runs `data/runs-v3/otrf-lateral` | D6 lateral SMB/DCE-RPC attack dev + report | Attack-only, tự gán nhãn theo timeline emulation |
| D6 synthetic | `ndr.synth.lateral.generate_lateral_corpus` | sinh tại `data/runs-v3/d6` | Fixture pipeline D6 | Synthetic; bị QC `window_coverage`, không dùng làm benign/report |

## Nguyên tắc dùng public

Theo spec [09](./09-ml-redesign.md) §6.1, §6.3–6.4:

- Public dùng cho **phát triển feature, robustness với biến thể lạ, D7 pretrain lexical và hard negative**.
- Không dùng public để chọn ngưỡng hay báo cáo FP/ngày; mọi ngưỡng chỉ calibrate trên benign của môi trường mục tiêu.
- Scorer train từ public chỉ được dùng sau 3 kiểm tra §6.4: environment probe, leave-one-source-out, và phải thắng heuristic cùng detector.
- **D3 public chỉ guard-limited**: benign CIC-IDS-2017 gần như không có failed auth nên calibration suy biến; model public dùng như guard `auth_fail_count ≥ 5`, threshold triển khai vẫn lấy từ benign target.
- `models-public/` được phép calibrate trên benign public theo spec §6.1, ghi `calibration_source="public"` + ngân sách trong metadata. **Giai đoạn lab-v3 không triển khai `models-public/`**: model triển khai là model lab-v3 recalibrate trên benign mạng đích ([`11-lab-ml.md`](./11-lab-ml.md)); public chỉ giữ để so sánh.

## Quy trình public v3

```bash
# Chuẩn bị run (mỗi nguồn một lần nếu cần)
uv run ndr dataset-prep --root data/datasets --out data/runs-v3
uv run ndr public-prep --source data/datasets/<nguồn> --out data/runs-v3/<nguồn>
uv run ndr dataset-qc --runs data/runs-v3 --json data/runs-v3/qc.json

# Bằng chứng chọn scorer (per detector, ghi ra .scratch)
uv run ndr audit --detector Dx --runs <run dirs...> --out <audit-dir> \
  --folds 3 --max-windows-per-run 2000 --fp-budget 24

# Build artifact public và đánh giá report split (một detector khi guard 7 GB)
uv run ndr public-train --runs data/runs-v3 --configs configs/public \
  --out models-public --detectors Dx
# Ghép các build riêng và sinh lại MANIFEST/public-eval/SHA256SUMS
uv run python scripts/assemble_public_models.py build-D1 ... build-D7 \
  --runs data/runs-v3 --out models-public
```

- `public-prep` ghi `run.json` + log JSONL + `qc.json` cho từng nguồn; mọi run mới là
  single-class theo detector nên LOSO giữ nguyên cả nguồn làm fold.
- `dataset-qc` xuất per-log `sha256` (hash byte gốc) cạnh digest nội dung, để phát hiện
  file hỏng sau copy/mount; lỗi UTF-8/JSON báo đúng `đường_dẫn:dòng`.
- Sửa nhãn: CIC-IDS-2017 dùng nhãn sửa của Engelen et al. (2021) và loại mọi nhãn attack
  khỏi block benign; IoT-23/CTU-13 lấy nhãn từ `conn.log.labeled`/scenario của
  Stratosphere; OTRF gán theo timeline emulation; `cic-ids-2017-benign-downloads` là 10
  bản sao một cửa sổ nên chỉ tính một run. CIC bot Friday có nhiều bot online cùng lúc:
  `_bot_runs` gộp mỗi bot thành một run trên toàn khoảng hoạt động (migration một lần:
  `uv run python scripts/merge_cic_bot_runs.py --runs data/runs-v3/d5 --raw data/datasets/cic-ids-2017/raw/friday`);
  chạy lại từ raw cho **mọi** log type qua `prepare_lab_runs`. Alert không khớp attack
  run được báo riêng là attack-run unmatched, không tính FP/ngày benign; trong D5 có 2
  web traffic benign của workstation Friday bị xếp vào nhóm này nên FP/ngày hơi thấp.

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
- `dataset-qc --runs data/runs-v3 --json data/runs-v3/qc.json` ghi QC từng run/nguồn, từng loại log: distinct timestamp, dòng trùng khít, DNS request/response tách uid + tỷ lệ row một phía, coverage window 300 s + gap nội bộ. QC còn cờ benign có conn tới attacker/C2 của attack run trùng thời gian cùng source, victim broadcast/network, và capture trùng nội dung (content hash). Ngưỡng đổi bằng `--threshold KEY=VALUE`; nguồn vi phạm bị loại khỏi vai trò benign, ghi trong báo cáo. `log_coverage` (log không phủ đầu/cuối run quá `max_gap_seconds`) là **warning**, không nằm trong `flags`, nên không loại vai trò benign và không chặn `recalibrate`.
- QC `data/runs-v3`: 468 run vật lý/20 role `(source, variant)`; `cic-ids-2017/*` (12 block benign + attack) và `uwf`, `mta` sạch (coverage 1.000, DNS split 0; CIC benign gap nội bộ ≤ 18 s). `graph-tunnel/graph-tunnel-normal` bị cờ `distinct_ts:dns` (0.003–0.005), `dns_split` (0.77–0.79), `internal_gap` (3 run, 1022/1048/6101 s) và coverage (2 run); `graph-tunnel/graph-tunnel` (attack) sạch. 11 biến thể D6 synthetic bị cờ coverage/distinct. Duplicate capture, benign-contamination và broadcast victim = 0.
- Run chuẩn bị trước bản sửa dedup không còn hợp lệ: dedup theo `uid` làm mất các dòng DNS/HTTP nhiều transaction trên cùng một `uid`; dùng `data/runs-v3` do `dataset-prep` sinh sau bản sửa (chỉ bỏ event trùng khít).
- `dataset-train` bỏ qua (skip) detector không đủ benign window calibration ở ngân sách production; không tạo model giả. Public có model riêng trong `models-public/` (scorer + public calibration + report metrics), không dùng chung `models/` lab.
- Image v2 chỉ chứa code; model do `ndr lab-train` sinh theo split manifest và mount lúc chạy. Image v1 `ndr-ml:0.2.0` có model + smoke fixture là artifact lịch sử, không tái lập từ repo.
- Chưa chuyển sang ML VM target, chưa chạy `run-infer.sh` cron, chưa `--export-elk` vì thiếu `ML_HOST` và ELK credentials/CA.

## Lab PVE v3 (`data/lab-v3`)

Nguồn dữ liệu chính của giai đoạn lab-v3 là corpus tự thu trên PVE, không phải public:

- Capture `tcpdump` trên `vmbr1` tách hai luồng internal (LAN↔LAN) / external (qua gateway), merge theo giờ rồi replay bằng Docker ghim Zeek 9.0.1 + Suricata 8.0.x + ET Open snapshot (sha256 rule ghi trong manifest).
- `lab/pve/daily.sh` dựng day manifest, prepare run `data/lab-v3/<run-id>/` (mỗi `run.json` + `conn,dns,http,ssl,ssh,ftp,files,smb_*,dce_rpc,notice.jsonl` + `eve.jsonl`), cắt benign theo host nguồn, rồi `dataset-qc`.
- Lịch ngày 1–2 train, 3–5 calibration (benign), 6–7 report; biến thể train/report chốt trong `configs/lab-v3-splits.json`. Thu theo ngày local +07 nhưng `lab-train`/`lab-eval` gán ngày run bằng date UTC của `start_ts` (benign local midnight = D-1 UTC), nên split/report tính theo UTC và phải thu hết ngày **2026-12-19 local** (lượt 01:10 ngày 19 xử lý ngày local 18).

```bash
# Kiểm tra topology và chạy một ngày thu (trên PVE)
uv run ndr labgen inventory --json
lab/pve/daily.sh --day 2026-12-12 --dry-run   # chỉ liệt kê retention, không merge
lab/pve/daily.sh --day 2026-12-12

# Chạy attack/benign thủ công khi cần
uv run ndr labgen attack --split train --day 2026-12-13 --seed 7
uv run ndr labgen benign --profile client --day 2026-12-13
uv run ndr labgen day-manifest --day 2026-12-13 --out /mnt/hdd-other/ndr-lab/manifests/2026-12-13.json

# Train/eval corpus đã chép về repo
uv run ndr lab-train --runs data/lab-v3 --splits configs/lab-v3-splits.json --out models-lab-v3
uv run ndr lab-eval --runs data/lab-v3 --models models-lab-v3 --compare \
  --out data/lab-v3/eval/eval.json
uv run ndr lab-eval --runs data/lab-v3 --models models-lab-v3 --compare \
  --match-budget --out data/lab-v3/eval/eval-matched.json
```

- `data/lab-v3/` gitignore (pcap/log lớn); artifact báo cáo là `data/lab-v3/eval/eval.json`, `data/lab-v3/eval/eval-matched.json`, `models-lab-v3/*/metadata.json` và `docs/ai-ml-ndr/audits/lab-v3.md`.
- Chi tiết topology, biến thể né ngưỡng, hai thành phần model và stream worker: [`11-lab-ml.md`](./11-lab-ml.md).

## Artifact của đồ án

- `models-public/` (gitignore) build bằng `ndr public-train` từ `data/runs-v3` +
  `configs/public/D1..D7.json`; do report D2 có run IoT-23 1.9 GB vượt guard 7 GB, mỗi
  detector được build riêng (`--detectors Dx`) rồi ghép cây cuối, sinh lại
  `MANIFEST.json`/`public-eval.json`/`SHA256SUMS`. `public-eval.json` là số report
  authoritative; audit doc tương ứng đã cập nhật theo.
- Không commit model: `models/`, `models-lab/`, `models-public/`, `artifacts/smoke/` đều gitignore; `models-lab-v3/` (output của `lab-train` lab-v3) cũng là artifact, không commit.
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

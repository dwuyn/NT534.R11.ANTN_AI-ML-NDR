# D2/D3 — so sánh nguồn dữ liệu train

**Chẩn đoán offline; quyết định triển khai: HOLD.** Cả 6 bundle dùng cùng `zeek-ml-v1` (LightGBM + Isolation Forest), cùng cấu hình và cùng 405 run benign PVE để hiệu chỉnh ở ngân sách danh nghĩa 1 cảnh báo/ngày/detector. `Public-only` chỉ nói về dữ liệu **fit model**, không nói về calibration. Không đưa IP định danh, verdict rule hay điểm heuristic vào feature.

## Dữ liệu và tiêu chí

- Mỗi detector: `public-only` dùng 6 benign + 2 attack của CIC-IDS-2017, `PVE-only` dùng 275 benign + 10 attack PVE, `public + PVE` lấy hợp hai tập. D2 public là hai đoạn cùng họ scan CIC; D3 là SSH/FTP Patator. Kích thước tập fit khác nhau, nên đây không phải thí nghiệm kiểm soát cùng số lượng mẫu.
- Tất cả nhánh đã khóa split trước fit, từ chối trùng run/capture group và khoảng thời gian cùng nguồn chồng giữa các tập. Public dùng log Zeek đã chuẩn bị và nhãn đã QC; phiên bản `run.json` hiện tại là nguồn ground truth. Không đổi cách gán nhãn hay tạo traffic mới.
- PVE report: 179 benign (7,458 ngày quan sát quy đổi) và 7 attack D2 / 10 attack D3. Public D2: 2 capture IoT-23 có nhãn scan từ hai nhóm capture và 4 run benign (1,135 ngày quan sát); không bao gồm các capture Mirai dung lượng lớn. Public D3: 1 run SSH có nhãn từ CSE-CIC-IDS2018, **không có benign** cho nguồn đó; đo FP riêng trên 3 block CIC-IDS-2017 giữ lại (3,717 giờ), không ghép hai nguồn thành một phép đo FP/recall cùng môi trường.
- Không fit hoặc chọn ngưỡng bằng bất kỳ run đánh giá nào. PVE và public đã từng dùng ở các audit cũ, nên đây không phải holdout mới để phê duyệt production. Ngân sách calibration giống nhau không có nghĩa FP/ngày quan sát bằng nhau.

## Kết quả LightGBM + Isolation Forest

| Detector | Nguồn fit | PVE recall | PVE FP/ngày | Public recall | Public benign FP/ngày |
|---|---|---:|---:|---:|---:|
| D2 | Public-only | 7/7 | 0,00 | 2/2 | 31,71 (36) |
| D2 | PVE-only | 7/7 | 0,00 | 2/2 | 37,87 (43) |
| D2 | Public + PVE | 7/7 | 0,00 | 2/2 | 51,08 (58) |
| D3 | Public-only | 10/10 | 0,00 | 1/1 | 200,18 (31) |
| D3 | PVE-only | 10/10 | 0,27 | 1/1 | 852,38 (132) |
| D3 | Public + PVE | 10/10 | 0,27 | 1/1 | 12,91 (2) |

Số trong ngoặc là số cảnh báo benign thực tế, không phải số cửa sổ. D3 public benign là CIC; recall public D3 là CSE. Kết quả public đều dùng calibration PVE nên đo độ chuyển giao của **ngưỡng PVE**, không phải FP sau hiệu chỉnh tại nguồn public.

- **D2:** Không thấy lợi ích khi gộp hai nguồn ở điểm vận hành này. Giữ `public-only` làm ứng viên đối chiếu trên tập mới: cùng recall, ít FP nhất trên benign IoT-23, dù 31,71/ngày vẫn cao. Isolation Forest riêng của `public-only` cũng đạt 7/7 PVE và 2/2 IoT-23; chưa đủ bằng chứng giữ LightGBM.
- **D3:** Giữ `public + PVE` làm ứng viên kiểm chứng khi ưu tiên chuyển giao: 2 FP trên 3,717 giờ CIC, so với 31 của `public-only` và 132 của `PVE-only`. Trên PVE, `public-only` có ít FP hơn (0 so với 2). Một mẫu dương CSE không đủ để xếp hạng recall.
- Không đổi model live. Cần benign VMware để hiệu chỉnh và đo báo động giả ngoài mẫu, cùng dữ liệu có nhãn chưa từng dùng để so sánh ở mức FP/ngày thực tế tương đương.

## Tái lập

Từ worktree `lab-v3`, dùng corpus public `data/runs-v3` ở checkout gốc và corpus PVE ở worktree:

```sh
uv run python -m scripts.compare_d2_d3 \
  --public ../../data/runs-v3 --pve data/lab-v3 \
  --out data/d2-d3-source-comparison
```

Kết quả nằm trong `comparison.json`, manifest khóa split trong `split.json`, 6 bundle trong `models/` dưới thư mục `--out`. JSON có cả điểm Isolation Forest riêng, số run phát hiện, FP, độ trễ và khoảng tin cậy. Chọn thư mục đầu ra mới khi chạy lại.

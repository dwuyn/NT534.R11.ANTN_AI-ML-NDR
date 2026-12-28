# Kịch bản ghi hình NDR — D2 và D3 chạy live

> Cập nhật 2026-12-28. Thời lượng khoảng 5 phút sau khi cắt đoạn chờ.

Phần chính chạy thật trên PVE: tấn công trong lab, alert ML lên Kibana, LLM giải thích alert. D1 và D7 chỉ là replay log đã lưu, có thể bỏ nếu thiếu thời gian. D4, D5, D6 không nằm trong video.

## 1. Phân cảnh

| Đoạn | Màn hình và thao tác | Lời thoại |
|---|---|---|
| 1. Kiến trúc (30 giây) | Sơ đồ ba lớp trong [tài liệu thiết kế](./12-ml-llm-design.md#2-kiến-trúc) | "Suricata và ML chạy độc lập trên cùng traffic. LLM chỉ đọc alert mà ML đã ghi để giải thích, không quyết định phát hiện và không chặn kết nối." |
| 2. Tấn công (30 giây) | Terminal trên host PVE, chạy lệnh ở §2 | "Trong lab có traffic bình thường chạy nền. Tôi quét cổng từ một máy, rồi dò mật khẩu FTP từ máy khác. Hai kiểu này không có trong dữ liệu train." |
| 3. Chờ (cắt) | Quay đồng hồ, cắt khoảng 4 phút | "Alert ra sau hơn 3 phút, vì worker chờ log Zeek đến đủ rồi mới chấm cửa sổ 5 phút." |
| 4. Alert ML (60 giây) | Kibana → `ndr-ml-alerts`, mở alert `port_scan` rồi `brute_force`. Chỉ `ndr.scenario`, `source.ip`, `ndr.evidence.top_features` | "D2 chấm theo số đích, host và cổng kết nối lỗi khác nhau. D3 chấm theo số lần đăng nhập sai và phiên SSH không rõ kết quả." |
| 5. Triage (75 giây) | Kibana → `ndr-ml-triage`, lọc cùng `ndr.alert_id`. Chỉ `facts` trước, rồi `ai.summary`, `ai.hypotheses`, `ai.caveats` | "Mã đo số liệu từ log Zeek. LLM chỉ diễn giải số đó, luôn kèm một giả thuyết vô hại, và nêu điều log không cho biết. Con số không có trong số đo thì câu trả lời bị từ chối." |
| 6. Kết quả (45 giây) | Bảng ở §3 | "24 lượt tấn công mới đều bị bắt, Suricata bắt 3. Tám kiểu này model đã thấy khi train. Với bốn kiểu chưa từng thấy, mới thử 9 lượt và bắt cả 9." |
| 7. Giới hạn (30 giây) | §4 | "Kết quả này chỉ đúng cho lab. D5, D6, D7 chưa đạt nên không bật." |

## 2. Lệnh tấn công

Chạy trên host PVE. Script chỉ cho phép nhắm năm máy lab. Mỗi lần quay dùng một file kết quả mới, nếu không script sẽ bỏ qua lượt đã ghi.

```bash
PYTHONPATH=/opt/ndr-live /opt/ndr-lab/repo/.venv/bin/python \
  /opt/ndr-live/lab/pve/live_attacks.py --suite unseen \
  --variants nc_sweep,ftp_raw_slow --gap 60 \
  --out /root/demo-$(date +%s).jsonl
```

Lệnh chạy khoảng 3 phút: `nc_sweep` từ `10.77.0.11`, rồi `ftp_raw_slow` từ `10.77.0.12`. Hai lần quay nên cách nhau ít nhất 25 phút để alert không gộp với lần trước.

Triage chạy hai lần cho mỗi alert: ngay khi alert xuất hiện, và một lần nữa khi alert ngừng lớn khoảng 5 phút. Muốn quay số đo đầy đủ thì đợi khoảng 12 phút sau khi tấn công. Alert chỉ có một cửa sổ (`alert.count` = 1) không cần triage lại.

## 3. Số liệu được phép nói

| Phép đo | D2 | D3 |
|---|---:|---:|
| 24 lượt mới của 8 kiểu đã train (28/12, 01:15–05:33) | 12/12 | 12/12 |
| 9 lượt của 4 kiểu chưa từng train (27–28/12) | 4/4 | 5/5 |
| Báo động giả trong 1,63 ngày sạch | 0 | 0 |

- **Độ trễ alert** ở 24 lượt: trung vị 201 giây, tối đa 250 giây.
- **Suricata** bắt 3/24, đều là `udp_ports`.
- **Triage** bản mới: 9/9 alert tối 28/12 có bản giải thích hợp lệ, trễ trung vị 20,5 giây.

Nguồn: [biên bản nghiệm thu §10](./audits/pve-live-acceptance.md#10-kết-quả-chạy-thật-vòng-3).

## 4. Những điều không được nói

| Tránh | Lý do |
|---|---|
| "Recall 100%" không kèm phạm vi | 24 lượt thuộc các kiểu đã có trong tập train, cùng một lab |
| "Không có báo động giả" | Mới đo 1,63 ngày; khoảng tin cậy 95% vẫn cho phép tới 2,27 lần/ngày |
| "RAG" | Playbook là bảng tĩnh trong mã |
| "LLM phát hiện" hoặc "LLM xác nhận tấn công" | LLM chỉ diễn giải, analyst kết luận |
| "Mức độ do AI chấm" | Mọi alert đều là `high` và `confidence` gần như hằng số |
| "D7 phát hiện DNS tunnel live" | Trên live D7 chấm mọi cửa sổ `example.test` bình thường vượt ngưỡng |

Không quay màn hình đăng nhập, `.env`, `.env.llm` hoặc khóa API.

## 5. Dự phòng khi không chạy live được

- **Kibana:** chọn khoảng 28/12, 21:25–21:50 (+07). Có đủ dò mật khẩu SSH từ `10.77.0.12` và quét cổng FIN từ `10.77.0.13`. Không dùng hai alert của `10.77.0.11` lúc 20:45 và 21:10: bản triage của chúng viết trước khi sửa lỗi đo, có chi tiết sai.
- **Không có mạng:** triage cần Internet. Alert ML vẫn ra bình thường, chỉ thiếu bản giải thích.
- **Replay D1 và D7**, chạy từ thư mục gốc repo trên máy có dữ liệu cục bộ. Gắn nhãn "Replay log đã lưu, không live":

```bash
# D1: thêm bằng chứng vào alert D2, không tạo hay xóa alert nào
(cd .worktrees/lab-v3 && .venv/bin/python ../../.scratch/ml-retrain-dec27/d1/demo.py)

# D7: 2/2 ca đã lưu; mẫu DNS bình thường tổng hợp vẫn vượt ngưỡng 2/364 cửa sổ
(cd .worktrees/lab-v3 && .venv/bin/python ../../.scratch/ml-retrain-dec27/d7/demo.py)
```

## 6. Kiểm tra ngay trước khi quay

1. Trong CT 220, tại `/data/ndr-live/deploy/pve`: `docker compose ps` đủ 9 dịch vụ, `suricata` và `elasticsearch` là `healthy`.
2. `docker compose logs --tail 1 triage`: `errors` và `exhausted` bằng 0.
3. Bản ghi `ndr-ml-health` mới nhất: `model_versions` chỉ có `scan` và `brute`, `scoring_errors` bằng 0. `missing_detectors` liệt kê D1, D5, D6, D7 là đúng ý.
4. Trên host PVE: `systemctl is-active ndr-benign-live ndr-span` trả về `active` cả hai.

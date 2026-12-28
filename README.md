# Lớp AI/ML và LLM triage cho NDR

Đồ án NT534. Repo này bổ sung hai lớp cho hệ NDR ở [`qth24/NDR`](https://github.com/qth24/NDR) (Zeek, Suricata, ELK, pfSense):

- **ML** đọc log Zeek và phát hiện hành vi tấn công, độc lập với rule.
- **LLM triage** giải thích alert ML cho analyst. LLM không phát hiện và không chặn.

> Cập nhật 2026-12-28. Mã mới nhất nằm ở nhánh **`lab-v3`**.

## Bắt đầu từ đâu

| Bạn cần | Đọc |
|---|---|
| Triển khai lên NDR VMware đang chạy | [`deploy/vmware/README.md`](deploy/vmware/README.md) |
| Hiểu thiết kế, lý do và vấn đề còn mở | [`docs/ai-ml-ndr/12-ml-llm-design.md`](docs/ai-ml-ndr/12-ml-llm-design.md) |
| Xem số liệu và cách đo | [Biên bản nghiệm thu PVE](docs/ai-ml-ndr/audits/pve-live-acceptance.md), nhất là §10 |
| Quay demo | [`docs/ai-ml-ndr/13-demo-ghi-hinh.md`](docs/ai-ml-ndr/13-demo-ghi-hinh.md) |
| Dựng lại bản chạy trên lab PVE | [`deploy/pve/README.md`](deploy/pve/README.md) |

Các tài liệu 01–11 là lịch sử; phần nào hết hiệu lực được ghi ở §10 của tài liệu thiết kế.

## Kiến trúc

```mermaid
flowchart LR
  T[Traffic] --> S[Suricata, rule] --> K[Kibana, analyst]
  T --> Z[Zeek]
  Z --> W[Worker ML: D2, D3] --> A[(ndr-ml-alerts)]
  A --> L[LLM triage] --> R[(ndr-ml-triage)]
  A --> K
  R --> K
```

Ba lớp độc lập: tắt ML hoặc LLM thì rule vẫn chạy. Alert ML không nối tới phản hồi tự động.

## Tình trạng hiện tại

### Nơi đang chạy

| Môi trường | Rule | ML | Triage |
|---|---|---|---|
| Lab PVE | Suricata, live | D2 và D3, live | Live |
| NDR VMware (`qth24/NDR`) | Đang chạy | **Chưa triển khai** | **Chưa triển khai** |

### Detector

| ID | Phát hiện | Trạng thái | Lý do |
|---|---|---|---|
| D2 | Quét cổng | **Dùng được** | Kết quả ở bảng dưới |
| D3 | Dò mật khẩu SSH, FTP | **Dùng được** | Kết quả ở bảng dưới |
| D1 | Bất thường chung | Tắt | Chỉ làm bằng chứng phụ, không tự tạo alert |
| D5 | C2 beacon | Tắt | Bắt 0/2 ca HTTPS giữ riêng; tạo 2 alert sai khi chạy live |
| D6 | Di chuyển ngang | Tắt | Nhãn train cũ sai: các cửa sổ "tấn công" thực ra là upload SMB bình thường. Mã đã sửa để từ chối nhãn đó; cần thu lại dữ liệu rồi train |
| D7 | DNS tunnel | Tắt | Model chỉ học "domain lạ hay quen", nên báo nhầm domain bình thường. Cần đổi feature rồi train lại |
| D4 | Tải malware | Ngoài phạm vi | – |

### Kết quả đo live trên PVE, 27–28/12/2026

| Phép đo | D2 | D3 |
|---|---:|---:|
| 24 lượt mới của 8 kiểu đã có trong tập train | 12/12 | 12/12 |
| 9 lượt của 4 kiểu chưa từng train | 4/4 | 5/5 |
| Báo động giả trong 1,63 ngày sạch | 0 | 0 |

- Alert ra sau trung vị 201 giây. Suricata bắt 3 trong 24 lượt đầu.
- Triage: 9/9 alert mới có bản giải thích hợp lệ, trễ trung vị 20,5 giây.
- **Phạm vi:** các số này chỉ đúng cho lab PVE. Cận trên 95% của báo động giả còn 2,27 lần/ngày. Chưa có số nào cho VMware.

## Việc còn mở

1. **Triển khai lên VMware và hiệu chỉnh lại tại đó.** Bắt buộc trước khi báo cáo số liệu cho hệ này.
2. Đo thêm benign trên PVE cho đủ 3 ngày.
3. Mọi alert đều có mức `high` và `confidence` gần như bằng nhau, nên chưa xếp ưu tiên được.
4. Chấm mù xem LLM có hữu ích hơn mẫu câu cố định không.
5. D7 đổi feature, D6 thu dữ liệu có nhãn đúng, D5 giảm báo động giả.

## Cấu trúc repo

| Thư mục | Nội dung |
|---|---|
| `ndr/` | Mã: feature, model, stream worker, triage |
| `deploy/vmware/`, `deploy/pve/` | Cấu hình và hướng dẫn triển khai |
| `deploy/bundles/round3/` | Model D2/D3 kèm hash, đúng bản đang chạy trên PVE |
| `scripts/calibrate_target.py` | Hiệu chỉnh, đo và duyệt model cho một mạng mới |
| `scripts/promote_bundles.py` | Bước duyệt: từ chối model vượt ngân sách báo nhầm hoặc bỏ sót tấn công |
| `scripts/eval_live.py` | Chấm một đợt tấn công chạy live |
| `lab/pve/` | Lab PVE: traffic bình thường và tấn công thử |

**Không có trong git:** dữ liệu train, log thô, khóa API và mật khẩu. Key LLM và quyền vào PVE hỏi dwyn.

## Phát triển

```sh
uv sync --frozen
uv run pytest -q tests/unit/test_llm_worker.py   # chạy file test liên quan
```

Chạy toàn bộ test mất nhiều phút vì có train model.

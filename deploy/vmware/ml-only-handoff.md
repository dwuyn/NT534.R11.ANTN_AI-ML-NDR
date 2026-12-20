# VMware: Zeek-only ML và LLM triage

[Thiết kế ba lớp](../../docs/superpowers/specs/2026-12-21-ndr-three-layer-design.md) áp dụng cho `zeek-ml-v1`. Không dùng [runbook lịch sử](./runbook.md) để lắp rule ML vào response. Không đổi Filebeat, Kibana, Cases hoặc response của `qth24/NDR`.

## Train và kiểm tra offline

```sh
ndr lab-train --ml-only --runs data/lab-v3 --splits data/lab-v3/splits.json \
  --out models/zeek-ml-v1
ndr lab-eval --ml-only --runs data/lab-v3 --splits data/lab-v3/splits.json \
  --models models/zeek-ml-v1 --out data/lab-v3/eval/ml-only-v1.json
```

Report PVE này chỉ dùng để chẩn đoán; quyết định `hold` không phải lỗi train. Cần benign VMware tách riêng để hiệu chỉnh và kiểm tra FP, và holdout độc lập theo đặc tả trước khi phê duyệt. `ndr stream` từ chối artifact legacy, chưa hiệu chỉnh mạng đích hoặc chưa promote. Không sửa metadata hay checksum để vượt điều kiện này.

### Quyết định trên corpus lưu: `hold` cho cả 6 model

Đã train 6 bundle `zeek-ml-v1`. Replay PVE dùng 41 run có nhãn và 179 run benign (7,46 ngày quan sát quy đổi); artifact `data/lab-v3/eval/ml-only-v1.json`. D1 chỉ bổ trợ, không phát incident độc lập.

| Detector | LightGBM + Isolation Forest | FP benign | Isolation Forest riêng | FP benign |
|---|---:|---:|---:|---:|
| D2 Scan | 7/7 | 0 | 3/7 | 0 |
| D3 Xác thực | 10/10 | 2 | 7/10 | 3 |
| D5 Beacon | 2/4 | 22 | 0/4 | 8 |
| D6 Lateral | 0/14 | 3 | 4/14 | 0 |
| D7 DNS | 2/6 | 0 | 2/6 | 1 |

Toàn pipeline ML kết hợp có alert khớp 24/41 run và 27 FP benign (3,62/ngày); rule lưu sẵn khớp 21/41. Có 10 run cả hai bắt được, 14 chỉ ML, 11 chỉ rule. Số toàn pipeline ghép theo entity/thời gian với bất kỳ detector đủ điều kiện, không phải tổng các hàng trong bảng; số FP không ở cùng mức. Không dùng các số này để phê duyệt LightGBM hay Isolation Forest cho VMware.

Ưu tiên D2/D3 khi có tập độc lập. D2 ngang 4/4 so với 0/4 ở baseline lai, nhưng nhiều thành phần đã đổi nên không quy chênh lệch cho riêng guard. D5 sinh 22/27 FP của model kết hợp; D6 không giữ model kết hợp theo chẩn đoán và chỉ giữ Isolation Forest làm ứng viên đánh giá tiếp. Thiếu benign VMware, holdout độc lập, probe môi trường và ablation volume; giữ `deploy=false` và không đổi NDR live.

## Ranh giới khi được phép triển khai

- Filebeat thứ hai chỉ gửi giao thức Zeek vào Redis của sidecar. Không cho instance đó thay thế Filebeat hiện hữu. Đặt registry/queue riêng; giới hạn đường Redis trong MGMT.
- Tài khoản stream chỉ ghi `ndr-ml-detections`, `ndr-ml-alerts`, `ndr-ml-health`, và ghi/đọc `ndr-ml-raw` để hồi phục cửa sổ. Giới hạn quyền đọc lịch sử thô và cấu hình retention cho index này (giữ đủ horizon 6 giờ cộng độ trễ và thời gian khôi phục dự kiến). Nếu chưa có lịch sử thô, worker bắt đầu với bộ đệm trống và báo `rebuild_ok=false`; không hồi phục từ index rule.
- Dùng volume trạng thái `/opt/ndr/state-zeek-ml-v1` mới; không tái dùng spool của phiên bản lai. ES chưa ghi được lịch sử Zeek thì worker giữ batch trong Redis để retry, không chuyển toàn bộ log thô sang spool cục bộ. Redis có giới hạn dung lượng, Filebeat riêng dùng disk queue; giám sát backlog và lỗi ghi.
- Dùng data view analyst-only cho `ndr-ml-alerts`. Không import `kibana-rule-ndr-ml.json`, các rule ML legacy hoặc các file `response-policy-*` cho kiến trúc mới. Alert của sidecar không có `ndr.risk` hay `response`.
- Chạy triage ngoài worker ML. Thiết lập `NDR_ES_URL`, `NDR_ES_CA_CERT` và `NDR_ES_API_KEY` cho tài khoản chỉ đọc alert ML và chỉ ghi `ndr-ml-triage`. Khai báo model đang phục vụ qua `NDR_LLM_MODEL`, rồi chạy `python -m ndr.llm.worker --provider local --base-url http://127.0.0.1:8000/v1 --state-dir /var/lib/ndr-triage --poll-sec 30`. Không dùng provider giả làm kết quả vận hành. Alert đã lưu vẫn đọc được nếu triage tắt hoặc provider lỗi.
- Rollback bằng cách dừng riêng Filebeat thứ hai, stream và triage. Không đổi policy trên lớp rule và không quay lại scorer heuristic.

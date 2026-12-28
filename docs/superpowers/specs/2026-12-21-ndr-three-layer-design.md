# NDR: tách lớp rule, ML và LLM triage

Ngày 2026-12-21 · D2/D3 và triage chạy live trên PVE từ 2026-12-28; chưa triển khai lên VMware. Xem [tình trạng hiện tại](../../../README.md) và [hướng dẫn triển khai VMware](../../../deploy/vmware/README.md).

Đặc tả này thay các quyết định về feature lớp 0, guard phát hiện, fallback, D8/risk fusion, hợp đồng triển khai và đánh giá ML trong [thiết kế lab-v3 ngày 12-12](./2026-12-12-ml-lab-streaming-design.md). Không sửa `qth24/NDR`, cấu hình đang chạy hay kết quả lịch sử. Phạm vi model: D1, D2, D3, D5, D6, D7; không thêm D4.

## 1. Ranh giới với hệ thống đã triển khai

Nguồn đối chiếu: `qth24/NDR` tại [`feb2ed5`](https://github.com/qth24/NDR/tree/feb2ed501a33e9350928dfca63377bc00b35a667). Theo [sensor](https://github.com/qth24/NDR/blob/feb2ed501a33e9350928dfca63377bc00b35a667/sensor/README.md) và [cấu hình Filebeat](https://github.com/qth24/NDR/blob/feb2ed501a33e9350928dfca63377bc00b35a667/sensor/filebeat/filebeat.yml), Zeek và Suricata sinh JSON trên sensor thụ động; Filebeat hiện hữu chuyển log đến Elasticsearch qua HTTPS. Kibana, `ndr-response`, pfSense và Cases thuộc NDR hiện hữu. Đây là hợp đồng dựa trên repo, không phải kết quả kiểm tra hạ tầng live.

| Lớp | Đầu vào | Đầu ra và quyền |
|---|---|---|
| **Rule — NDR hiện hữu** | Suricata EVE/ET Open; các notice Zeek và rule Kibana hiện hữu | Giữ nguyên phát hiện, policy phản hồi và Cases; không phụ thuộc ML/LLM. |
| **ML — sidecar** | Bản sao telemetry giao thức Zeek, không có verdict | Điểm và alert độc lập theo model. Chỉ ghi index `ndr-ml-*`; không gọi cơ chế phản hồi. |
| **LLM — triage** | Alert ML đã lưu, bằng chứng tối thiểu, playbook; tham chiếu rule trùng nếu có | Ghi bản triage riêng cho analyst. Không đổi điểm, trạng thái hay nội dung alert ML; không thực thi hành động. |

```mermaid
flowchart LR
  T[Traffic mirror] --> S[Suricata ET Open]
  T --> Z[Zeek]
  S --> F[Filebeat hiện hữu]
  Z --> F
  F --> K[Elastic và Kibana hiện hữu]
  K --> R[Response và Cases hiện hữu]
  Z -->|Telemetry giao thức| B[Filebeat riêng và Redis]
  B --> M[ML sidecar]
  M --> A[Alert ML đã lưu]
  A --> L[LLM triage độc lập]
  K -.->|Tham chiếu rule nếu có| L
  A --> H[Analyst]
  L --> H
```

## 2. Phát hiện bằng ML

**Telemetry.** Sidecar lấy bản sao log giao thức từ `/opt/zeek/logs/current/`, bằng Filebeat thứ hai có registry/queue riêng; theo allowlist log `conn`, `dns`, `http`, `ssl`, `ssh`, `ftp`, `smb_mapping`, `smb_files`, `dce_rpc` cho các model trong phạm vi. Không đưa `eve`, `notice`, `intel`, alert Kibana hoặc kết quả triage vào luồng suy luận hay warm-up từ ES. Nhánh Filebeat → ES hiện hữu không đổi.

**Cửa sổ và feature.** Train, recalibrate, backfill, batch và stream dùng cùng một hợp đồng feature. Giữ số đo hành vi (số đích, tỷ lệ lỗi xác thực, nhịp kết nối, thống kê DNS/SMB) và thống kê cửa sổ dài. Không dùng `l0_*`, điểm heuristic, cờ sao chép điều kiện rule, hoặc verdict rule làm feature. Chỉ lọc record theo tính hợp lệ, vai trò giao thức/phạm vi quan sát và số mẫu tối thiểu để phép đo xác định. Không đòi đủ số lỗi, số đích hay tên DNS khác nhau theo ngưỡng nghi vấn, hoặc có RPC primitive cụ thể, rồi mới chấm điểm. IP, UID và `community_id` dùng để ghép/ngữ cảnh, không là feature định danh.

**Scorer và calibration.** D2/D3/D5/D6/D7 xét LightGBM + Isolation Forest; D5 giữ hai mức với calibration riêng. D1 dùng Isolation Forest làm bằng chứng bổ trợ ML, không phát incident độc lập trong bản này. Trên cùng tập cửa sổ hợp lệ, đổi score thành p-value theo benign mạng đích; với `m` thành phần, alert theo `min(1, m × min(p)) ≤ α`, trong đó `α` lấy từ ngân sách alert/ngày và mật độ cửa sổ benign. Không áp dụng `event_guard`, `calibration_guard` hay ngưỡng heuristic lần hai. Ngân sách hiệu chỉnh là mục tiêu, không phải bảo đảm FP/ngày thực tế. Thiếu benign để fit/calibrate tách rời hoặc không đủ độ phân giải ở ngân sách yêu cầu thì không công bố detector sẵn sàng cho mạng đích.

Nếu LightGBM không đạt tiêu chí ở §5, dùng **Isolation Forest đã được hiệu chỉnh riêng (`m=1`)** nếu nó đạt ngân sách trên benign độc lập. Nếu không, không phát alert cho detector chưa đạt; báo trạng thái ở `ndr-ml-health`. Không fallback sang heuristic, không xóa tay file trong bundle hai thành phần. Artifact mới phải mang phiên bản hợp đồng feature/scorer mới, danh sách feature và calibrator theo mức; loader từ chối bundle cũ, bundle thiếu thành phần hoặc chưa calibrate mạng đích. Đổi phiên bản không dùng lại score/ngưỡng cũ.

**Alert ML.** Ghi detection tại `ndr-ml-detections` với detector/mức, model + feature version, thời gian cửa sổ, entity, score, ngưỡng, p-value, số đo nổi bật và tham chiếu log. `ndr-ml-alerts` chỉ được tạo từ detection ML vượt ngưỡng; nhóm trùng theo detector, entity và thời gian để có `alert_id` ổn định. Trong đường triển khai này thay D8 trộn tín hiệu bằng nhóm alert ML: rule-only, điểm cộng do rule xác nhận và gate `ndr.risk` cũ không quyết định xuất alert. Kibana hiển thị ML bằng luồng analyst-only, không import nhánh `ndr-ml-*` vào response policy; không gửi ML alert sang pfSense/endpoint. Mất Redis, model hay writer ML không dừng NDR hiện hữu.

## 3. LLM triage sau phát hiện

Consumer độc lập đọc alert ML **đã ghi bền vững** từ Elasticsearch. Không gọi LLM trong critical path của inference, ghi alert hoặc ACK raw event. Nhận alert ML kể cả khi không tra được rule; không chờ rule trùng. Khi có quyền đọc, chỉ lấy tham chiếu/metadata giới hạn của sự kiện rule khớp thời gian và entity; ưu tiên `community_id`, nếu thiếu thì chỉ ghép theo cặp endpoint và thời gian chồng lấn. Không gộp rule-only thành alert ML; nếu ghép không chắc chắn thì để trống hoặc ghi rõ không chắc chắn.

Yêu cầu triage dùng danh sách trường cho phép từ alert, playbook cục bộ và số đo do mã tính từ `ndr-ml-raw` (cập nhật 2026-12-27; xem [thiết kế LLM](../../ai-ml-ndr/12-ml-llm-design.md) §4). Log/evidence là dữ liệu không tin cậy, không phải chỉ dẫn. Không gửi log thô, payload, secret hoặc danh tính nội bộ nguyên bản đến provider ngoài; provider ngoài chỉ bật khi có phê duyệt egress và đã rút gọn/ẩn danh. Bản triage gồm `alert_id`, thời điểm, model/provider, trạng thái và `ai` đã kiểm tra schema: tóm tắt, tham chiếu bằng chứng, giả thuyết, MITRE nếu có cơ sở, bước xác minh và điều chưa chắc chắn. Không cấp công cụ thực thi, API phản hồi hoặc quyền ghi alert nguồn cho LLM.

Ghi riêng `ndr-ml-triage`, một kết quả thành công cho mỗi `alert_id` (ghi lặp cập nhật cùng id; làm lại một lần khi alert đã ngừng lớn thêm). Lưu trạng thái retry/lỗi độc lập; timeout, output sai schema hoặc provider lỗi không chặn xử lý alert kế tiếp và không thay đổi alert ML. Bỏ quyền đọc rule tùy chọn không làm mất triage. Analyst thấy trạng thái chưa triage/lỗi, không nhận kết luận thay thế do hệ thống đoán. Tận dụng `ndr.llm` và schema hiện hữu; `ndr llm-triage` hiện là CLI batch, chưa phải consumer ES.

## 4. Cutover và phạm vi thay đổi

- Khi triển khai, kiểm tra cùng một corpus qua train/recalibrate/infer/stream; mở nhánh ML mới ở chế độ shadow/analyst-only sau khi có bundle đúng phiên bản. Không tái dùng `models-lab-v3/` hay bật cấu hình response của gói lab-v3 cũ. Nếu cần rollback, dừng riêng ML/triage; không chuyển lại heuristic trong nhánh ML.
- Tích hợp triage sau khi alert ML đã có thể đọc độc lập; dùng tài khoản chỉ đọc alert, đọc log rule giới hạn nếu bật ngữ cảnh, và chỉ ghi index triage. Không yêu cầu thay đổi sensor/rule/response gốc để chạy hoặc rollback.
- Giữ code/artifact legacy ngoài đường triển khai mới khi cần tái lập benchmark; heuristic chỉ tồn tại ở đó, không là scorer, fallback hay feature của ML mới.

## 5. Đánh giá và điều kiện nghiệm thu

Dùng corpus lưu sẵn `data/lab-v3/`: chọn feature/hyperparameter trên train với nhóm theo run và biến thể; giữ benign calibration tách biệt. Bộ report PVE đã xem (`eval.json`, `eval-matched.json`) chỉ để chẩn đoán cutover; không coi là xác nhận độc lập. Xác nhận bằng telemetry đã lưu nhưng chưa dùng để chọn thiết kế hoặc dữ liệu đã gắn nhãn được phép dùng từ môi trường khác. Thu/nhập benign mạng đích theo luồng giám sát bình thường để đo drift và FP. Chưa đủ dữ liệu thì ghi **chưa đo**, không gắn nhãn deployment-ready.

| Kiểm tra | Điều kiện |
|---|---|
| Phần giá trị tăng thêm | Trên cùng run/cửa sổ đã gắn nhãn, báo `rule-only`, `ML-only`, giao và hợp; nêu rõ `ML \ rule` (run ML bắt được mà rule bỏ lỡ), FP tăng thêm và độ trễ. Báo riêng Suricata và toàn bộ rule đang dùng nếu đủ log. Dùng cùng tiêu chí ghép đúng đối tượng/thời gian và cùng thời gian benign quan sát; kèm số mẫu và khoảng tin cậy. Không ghi “cùng FP/ngày” nếu các điểm đo quan sát không tương đương. |
| Giữ LightGBM | Trên holdout độc lập, tăng recall so với Isolation Forest ở cùng mức FP/ngày và có phần recall tăng thêm ngoài rule hiện hữu; probe benign PVE ↔ mạng đích ROC-AUC ≤ 0,75; ablation bỏ feature volume vẫn giữ lợi thế. Thiếu bằng chứng thì chưa giữ LightGBM cho deployment. |
| ML không phụ thuộc rule | Thêm/bỏ/sửa toàn bộ EVE, Zeek notice và Kibana alert trong replay không làm đổi feature, p-value, alert hoặc ID ML. Cửa sổ hợp lệ trước kia bị guard loại vẫn được chấm; batch và stream cho cùng kết quả khi replay cùng log. |
| Tách lỗi và quyền | Rule vẫn chạy khi ML/LLM tắt. Kali/endpoint không nằm trong đường kiểm thử tích hợp: dùng record đã lưu hoặc fixture. Alert ML và thời điểm ghi không đổi khi tắt LLM, mô phỏng timeout hoặc bỏ quyền đọc rule; replay không nhân đôi bản triage. Không có action tự động từ index ML hoặc triage. |
| Chất lượng triage | Trên tập alert đã chốt trước, kiểm tra schema, tham chiếu đúng bằng chứng, có caveat khi thiếu dữ liệu, và bước xác minh phù hợp. LLM không được tính vào recall/FP của lớp phát hiện. |

[AUDIT lab-v3](../../ai-ml-ndr/audits/lab-v3.md) là baseline lịch sử của pipeline lai. Nhánh cũ `full_no_layer0` vẫn gọi `event_guard`; không dùng số của nhánh đó để tuyên bố ML độc lập hoặc để giải thích nguyên nhân từng miss.

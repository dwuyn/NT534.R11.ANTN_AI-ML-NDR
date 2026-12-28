# Thiết kế ML và LLM trong kiến trúc NDR

> Ngày 2026-12-26 · Tổng hợp theo mã ở commit `8df0642` (nhánh `lab-v3`) và kết quả vòng 3 trong [audit nghiệm thu](./audits/pve-live-acceptance.md). Phần LLM cập nhật ngày 2026-12-27, kết quả live ngày 2026-12-28.
> Trạng thái: D2 và D3 đang chạy live trên lab PVE, **chưa đủ 3 ngày benign để kết luận báo động giả**. D1, D5, D6, D7 đang `hold`. D4 ngoài phạm vi.

Tài liệu này mô tả thiết kế hiện hành. Các tài liệu trước (02, 08, 09, 11) còn giữ nhiều quyết định đã bị thay; §10 liệt kê phần nào hết hiệu lực.

## 1. Tóm tắt

1. **Ba lớp độc lập.** Rule phát hiện dấu hiệu đã biết, ML phát hiện hành vi, LLM giải thích alert ML cho analyst. Tắt ML hoặc LLM thì rule vẫn chạy.
2. **ML chỉ đọc log giao thức Zeek.** Không dùng alert Suricata, notice Zeek hay điểm heuristic làm đầu vào.
3. **Mỗi detector gồm LightGBM và Isolation Forest.** Điểm của cả hai được đổi thành p-value so với traffic bình thường của chính mạng đích, rồi so với ngân sách 1 báo động giả/ngày.
4. **LLM không phát hiện và không hành động.** Nó đọc alert đã lưu, trả JSON theo schema khóa chặt, và ghi vào index riêng.
5. **Không có phản hồi tự động** từ alert ML hoặc bản triage. Analyst quyết định.

## 2. Kiến trúc

```mermaid
flowchart LR
  T[Traffic lab] --> S[Suricata ET Open]
  T --> Z[Zeek]
  S --> FR[Filebeat rules]
  FR --> IR[(ndr-rule-suricata)]
  Z -->|conn, ssh, ftp| FM[Filebeat ML]
  FM --> R[(Redis ndr:raw)]
  R --> W[Worker ML]
  W --> IA[(ndr-ml-alerts)]
  IA --> L[Triage worker]
  IR -.->|tham chiếu nếu khớp| L
  L <-->|HTTPS, IP đã đổi bí danh| M[LLM ngoài lab]
  L --> IT[(ndr-ml-triage)]
  IR --> K[Kibana, analyst]
  IA --> K
  IT --> K
```

Sơ đồ là bản triển khai PVE ([`deploy/pve/`](../../deploy/pve/README.md)): mọi thành phần trừ LLM chạy trong CT 220, nhận bản sao traffic của các máy lab.

| Lớp | Đọc | Ghi | Không được phép |
|---|---|---|---|
| Rule | Traffic | `ndr-rule-suricata` | Phụ thuộc ML hoặc LLM |
| ML | Log giao thức Zeek | `ndr-ml-{raw,detections,alerts,health}` | Đọc verdict của rule; gọi phản hồi |
| LLM | `ndr-ml-alerts`, `ndr-ml-raw`, tùy chọn `ndr-rule-suricata` | `ndr-ml-triage` | Sửa alert; gọi phản hồi; gửi IP nội bộ hoặc log thô ra ngoài |

Quyền ở cột "Ghi" được ép bằng API key Elasticsearch riêng cho từng dịch vụ ([`setup.sh`](../../deploy/pve/setup.sh)), không chỉ bằng quy ước trong mã.

### Vì sao tách ba lớp

Bản trước đưa notice Zeek, alert Suricata và điểm heuristic vào feature, rồi lọc kết quả bằng guard kiểu rule. Khi đó không thể biết ML đóng góp gì ngoài việc lặp lại rule. Bản hiện hành bỏ cả hai, nên thêm hay xóa alert rule không làm đổi kết quả ML.

## 3. Lớp ML

### 3.1 Detector

| ID | Phát hiện | Đối tượng | Cửa sổ / bước | Log | Số feature | MITRE | Trạng thái |
|---|---|---|---|---|---:|---|---|
| D1 | Bất thường chung | host | 5 / 1 phút | conn | 11 | – | `hold`; chỉ làm bằng chứng phụ |
| D2 | Quét cổng | nguồn | 5 / 1 phút | conn | 3 | T1046 | Live trên PVE |
| D3 | Dò mật khẩu SSH/FTP | nguồn + dịch vụ | 5 / 1 phút | ssh, ftp | 10 | T1110 | Live trên PVE |
| D5 | C2 beacon | cặp host + cổng | 15 phút và 1 giờ / 5 phút | conn | 58 | T1071.001, T1573 | `hold` |
| D6 | Di chuyển ngang | nguồn | 10 / 1 phút | smb, dce_rpc | 32 | T1021.002, T1569.002 | `hold` |
| D7 | DNS tunnel | nguồn + domain | 5 / 1 phút | dns | 42 | T1048, T1071.004 | `hold` |

Danh sách feature chính thức nằm ở `ml_only_features()` trong [`two_component.py`](../../ndr/two_component.py). MITRE được gán cố định theo detector, model không suy ra.

### 3.2 Luồng chấm điểm

```mermaid
flowchart LR
  C[Cửa sổ và feature] --> G[LightGBM]
  C --> I[Isolation Forest]
  G --> P1[p-value 1]
  I --> P2[p-value 2]
  B[(Điểm benign của mạng đích)] --> P1
  B --> P2
  P1 --> M[Gộp Bonferroni]
  P2 --> M
  M --> Q{p gộp ≤ α?}
  Q -->|có| A[Detection là alert]
  Q -->|không| D[Chỉ lưu detection]
```

- **LightGBM** học từ tấn công có nhãn, nên nhận ra kiểu gần với tập train. Cấu hình nhỏ để hạn chế học thuộc: 100 cây, 8 lá, `learning_rate` 0,05.
- **Isolation Forest** chỉ học traffic bình thường, sau bước `RobustScaler`: 200 cây. Nó là đường dự phòng (`m = 1`) khi LightGBM không đủ bằng chứng.

### 3.3 Từ điểm model sang alert

Điểm thô của hai model không so sánh được với nhau, và không phải xác suất. Vì vậy mỗi điểm $s$ được so với $n$ cửa sổ bình thường của mạng đích:

$$p = \frac{\#\{b \ge s\} + 1}{n + 1}, \qquad p_{gộp} = \min(1,\; m \cdot \min_i p_i), \qquad \alpha = \min\left(\frac{F}{W_{ngày}},\; 0{,}01\right)$$

$F$ là ngân sách báo động giả mỗi ngày (đang dùng 1), $W_{ngày}$ là số cửa sổ bình thường mỗi ngày, $m$ là số model. Cửa sổ thành alert khi $p_{gộp} \le \alpha$. Không có guard hay ngưỡng heuristic nào sau bước này.

- `score` trong detection là $1 - p_{gộp}$: mức hiếm so với benign, **không phải** xác suất bị tấn công.
- $F$ là mục tiêu hiệu chỉnh, không bảo đảm số báo động giả thật sẽ bằng $F$.
- Thiếu benign để đạt độ phân giải cần thiết thì train báo lỗi, không tạo model.

### 3.4 Quy tắc chọn feature

| Quy tắc | Lý do |
|---|---|
| Không dùng IP, UID, `community_id` làm feature | Tránh học thuộc máy trong lab |
| Không dùng `l0_*` và các cờ chép điều kiện rule | Giữ ML độc lập với rule |
| D2/D3 không dùng feature nhìn lại 30 phút – 6 giờ | Tấn công trong tập train bị cắt ngắn, nên model học "lịch sử ngắn" thay vì hành vi |
| D2 chỉ giữ số đích, host và cổng **kết nối lỗi** khác nhau | Với bộ feature đầy đủ, một client thử lại dịch vụ chết bị chấm cao hơn quét thật |
| D3 đếm thêm phiên SSH không có verdict | Zeek không ghi thất bại với client OpenSSH mới, làm lọt dò mật khẩu |

Hai dòng cuối là bài học từ vòng 2. Đánh đổi của D2: quét chỉ chạm cổng mở có thể lọt vì không sinh kết nối lỗi.

### 3.5 Gom alert

Detection cùng rule, đối tượng và khung 15 phút gộp thành một alert có `alert_id` tất định ([`ml_alerts.py`](../../ndr/stream/ml_alerts.py)). Xử lý lại log chỉ ghi đè, không nhân đôi. D1 chỉ được đính kèm khi cùng nguồn và chồng thời gian.

Bộ gộp rủi ro D8 cũ (cộng điểm rule, intel, tài sản) không nằm trong đường chạy này. Alert ML không có trường `ndr.risk` và `response`, để rule phản hồi tự động cũ không bắt nhầm.

### 3.6 Stream worker

| Vấn đề | Cách xử lý |
|---|---|
| Log Zeek đến muộn | Chờ 120 giây rồi mới chốt cửa sổ. Rút ngắn sẽ mất log quét UDP |
| Worker chết giữa chừng | Mục Redis chỉ bị xóa sau khi kết quả được ghi hoặc spool xuống đĩa |
| Khởi động lại | Dựng lại tối đa 6 giờ lịch sử từ `ndr-ml-raw` |
| Elasticsearch lỗi | Detection và alert vào spool trên đĩa; log thô giữ trong Redis |
| Model sai hoặc thiếu | Từ chối chạy, không quay về heuristic |
| Theo dõi | Heartbeat 60 giây vào `ndr-ml-health`: độ trễ, log bị bỏ, lỗi chấm điểm |

Theo thiết kế, alert ra sau khoảng 3 phút.

### 3.7 Vòng đời model

```mermaid
flowchart LR
  T[Train trên lab] --> C[Hiệu chỉnh trên benign mạng đích]
  C --> E[Đo trên benign và tấn công giữ riêng]
  E --> G{Đạt FP và recall?}
  G -->|không| H[hold]
  G -->|có| P[promote_bundles.py]
  P --> L[Worker kiểm tra khi nạp]
```

Worker chỉ nạp bundle thỏa đủ các điều kiện:

- Mọi file có trong `SHA256SUMS` và khớp hash.
- Đúng hợp đồng `zeek-ml-v1`, đúng danh sách feature.
- `calibration_source = target` và `stage = production`.

`promote_bundles.py` là nơi duy nhất đặt `stage = production`. Nó kiểm tra con số trong `evidence.json`, nhưng không tự biết dữ liệu đo có độc lập hay không; người duyệt phải xác nhận điều đó.

## 4. Lớp LLM

### 4.1 Nguyên tắc: mã đo, LLM diễn giải

| Việc | Ai làm |
|---|---|
| Đếm đích, cổng, kết quả kết nối, đăng nhập sai và đúng | Mã, từ log Zeek ([`facts.py`](../../ndr/llm/facts.py)) |
| Tìm alert Suricata giữa cùng các máy | Mã |
| Gắn MITRE, danh sách bước trong playbook | Mã |
| Tóm tắt, nêu một giả thuyết tấn công và một giả thuyết vô hại | LLM |
| Nêu điều log không cho biết, chọn bước cần làm trước | LLM |
| Kết luận đúng/sai, chặn, cô lập | Analyst |

Số đo được lưu cùng bản triage, nên analyst đối chiếu được ngay và lọc được trong Kibana, ví dụ `facts.ssh_successful_logins_after > 0`. LLM hỏng thì số đo vẫn có trong bản ghi lỗi.

Không dùng LLM để phát hiện vì đầu ra thay đổi giữa các lần gọi, chậm hơn tốc độ log, và khó hiệu chỉnh theo ngân sách báo động giả.

### 4.2 Luồng triage

```mermaid
sequenceDiagram
  participant E as Elasticsearch
  participant W as Triage worker
  participant M as LLM
  W->>E: Đọc alert mới (30 giây một lần)
  W->>E: Đọc log Zeek trong khoảng thời gian của alert
  W->>W: Tính số đo của máy nguồn
  W->>E: Tìm alert Suricata giữa cùng các máy
  W->>M: Số đo, playbook, schema (IP đã đổi bí danh)
  M-->>W: JSON
  W->>W: Kiểm tra đầu ra, trả lại IP thật
  alt Hợp lệ
    W->>E: Ghi bản triage và số đo
  else Lỗi hoặc bị từ chối
    W->>E: Ghi lỗi và số đo, hẹn thử lại
  end
```

**Triage lại khi alert lớn thêm.** Alert được tạo khoảng 3 phút sau khi tấn công bắt đầu và còn lớn thêm tới 15 phút. Worker triage ngay, rồi làm lại một lần khi alert đã yên 5 phút. Trên một đợt dò mật khẩu FTP thật, lần đầu thấy 3 lần sai, lần sau thấy 36. `covers_until` cho biết bản triage tính đến thời điểm nào, `first_triaged_at` giữ thời điểm của bản đầu.

Triage chạy sau khi alert đã lưu, nên LLM chậm hay hỏng không làm trễ phát hiện. Tối đa 5 lần thử, thời gian chờ tăng dần từ 30 giây. Lần làm lại bị lỗi thì bản cũ được giữ.

### 4.3 Đầu vào

| Kịch bản | Số đo chính |
|---|---|
| `port_scan` | Số máy, cổng, đích; số đích từ chối, im lặng, mở mà không có dữ liệu, có trả lời; chia theo máy; mẫu cổng |
| `brute_force` | Theo từng dịch vụ: đích, số lần sai, khoảng cách giữa các lần, đăng nhập thành công trước và sau lần sai đầu, phiên SSH không rõ kết quả, phần mềm client |
| Kịch bản khác | Chưa có số đo; chỉ gửi giá trị feature của model |

Không gửi: `risk`, `confidence`, `level` (giống nhau ở mọi alert, xem §8.1), ID detection, UID, log thô, payload. Số đo tính trên **toàn bộ** traffic của máy nguồn, gồm cả phần bình thường; prompt nói rõ điều này. Phần mềm client SSH do phía kết nối tự khai nên chỉ giữ ký tự thường và tối đa 60 ký tự.

**Playbook là bảng tĩnh trong mã** ([`rag.py`](../../ndr/llm/rag.py)), không có vector store hay tìm kiếm tài liệu. Không nên gọi là RAG trong báo cáo.

### 4.4 Kiểm tra đầu ra

Schema riêng cho từng alert giới hạn sẵn `evidence` (tên số đo) và `actions` (bước trong playbook). Sau đó worker kiểm tra lại và từ chối nếu:

- Có **con số** không nằm trong đầu vào, kể cả số do model tự cộng hoặc làm tròn.
- Có IPv4 hoặc IPv6 không nằm trong đầu vào.
- Dẫn số đo hoặc bước không tồn tại.
- Khẳng định đã chặn, khóa hoặc cô lập.
- Sai schema hoặc tóm tắt rỗng.

Bộ kiểm tra biết một con số có tồn tại, không biết nó có được gán đúng chỗ hay không.

### 4.5 Model và hạ tầng

| Mục | Cấu hình PVE |
|---|---|
| Endpoint | `https://llm.sunnydev.qzz.io/v1/chat/completions`, API tương thích OpenAI |
| Model | `gpt-6.1-terra`; đổi bằng `LLM_MODEL` trong `.env` |
| API key | `setup.sh` hỏi khi cài, lưu trong `.env.llm` (quyền 600, không vào git) |
| Đầu ra | Tối đa 700 token, theo JSON schema strict |
| Nhật ký | Mỗi lượt gọi ghi kết quả và hash prompt vào `/state/audit.jsonl` |
| Nhiệt độ | 0,2, để lần thử lại không cho đúng câu trả lời cũ |
| Tốc độ | Trung vị khoảng 5 giây mỗi alert; bản llama.cpp cục bộ trước đây khoảng 2 phút |

**Ranh giới dữ liệu.** Worker chỉ gọi loopback hoặc đúng host ghi ở `--allow-host`, qua HTTPS, bỏ qua proxy và không theo redirect. Mọi IP được đổi thành bí danh và `community_id` bị bỏ trước khi gửi. Thời gian, cổng, số đo, phần mềm client và tên rule vẫn được gửi nguyên.

**So sánh model** với thiết kế này, mỗi model 22 alert live đã lưu, ngày 2026-12-27:

| Model | Được chấp nhận ngay | Trung vị (giây) | Chậm nhất (giây) |
|---|---:|---:|---:|
| `gpt-6.1-terra` | 21/22 | 4,7 | 6,9 |
| `gpt-6.1-sol` | 19/22 | 7,4 | 120,3 |
| `gpt-6.2-sol` | 22/22 | 9,5 | 12,6 |
| `gpt-6-luna` | 22/22 | 10,8 | 13,4 |

Giữ `gpt-6.1-terra`: nhanh nhất, và lượt bị từ chối là do tự cộng số, worker sẽ thử lại. Ba lượt của `sol` quá hạn 120 giây.

## 5. Dữ liệu được lưu

| Index | Nội dung | Khóa chống trùng |
|---|---|---|
| `ndr-ml-raw` | Log Zeek để dựng lại cửa sổ | hash nội dung log |
| `ndr-ml-detections` | Mọi cửa sổ đã chấm: điểm, ngưỡng, p-value, feature nổi bật | detector + IP/cổng + cửa sổ + mức (thiếu dịch vụ và domain, xem §8.2) |
| `ndr-ml-alerts` | Alert đã gom, bằng chứng, MITRE | `alert_id` |
| `ndr-ml-triage` | Bản triage, số đo, model, số lần thử, alert Suricata liên quan | `alert_id` (tách bản lỗi) |
| `ndr-ml-health` | Heartbeat | – |

Từ một alert có thể lần ngược về detection qua `evidence.detections` và về log Zeek qua `evidence.uids`.

## 6. An toàn

| Rủi ro | Biện pháp hiện có | Còn hở |
|---|---|---|
| Chèn chỉ dẫn vào log để lái LLM | Danh sách trường cho phép, schema đóng, không có công cụ, prompt coi dữ liệu là không tin cậy | Nội dung tự do trong tóm tắt vẫn có thể bị ảnh hưởng |
| LLM bịa thông tin | Số liệu do mã đo; từ chối con số, IP, bước không có trong đầu vào | Con số đúng nhưng gán sai chỗ không bị bắt |
| Lộ dữ liệu nội bộ | Chỉ một host ngoài được phép; IP đổi thành bí danh; Filebeat bỏ `user`, `password`, `arg` của FTP | Bên vận hành endpoint vẫn thấy thời gian, cổng, số đo và tên rule |
| Endpoint LLM ngừng hoặc hết hạn mức | Alert vẫn có; thử lại 5 lần | Sau 5 lần, alert không tự được triage lại |
| Model bị thay hoặc sai phiên bản | Hash, hợp đồng, cổng promote | `SHA256SUMS` không có chữ ký: ai ghi được cả thư mục thì sửa được cả hai |
| Đầu độc benign khi hiệu chỉnh | Thu trong lab có kiểm soát | Mạng thật chưa có bước lọc |
| Tự động chặn nhầm | Không có đường nối tới phản hồi | – |

## 7. Bằng chứng hiện có

Ba nhóm số dưới đây đo trên các phiên bản khác nhau, không so trực tiếp với nhau được.

### 7.1 Bundle `zeek-ml-v1` đầu tiên (2026-12-21)

41 lượt tấn công và 7,46 ngày benign lưu sẵn trên PVE. Nguồn: [handoff VMware cũ](https://github.com/dwuyn/NT534.R11.ANTN_AI-ML-NDR/blob/f036c33/deploy/vmware/ml-only-handoff.md).

| Detector | Hai model: bắt được | Báo động giả | Isolation Forest riêng: bắt được | Báo động giả |
|---|---:|---:|---:|---:|
| D2 | 7/7 | 0 | 3/7 | 0 |
| D3 | 10/10 | 2 | 7/10 | 3 |
| D5 | 2/4 | 22 | 0/4 | 8 |
| D6 | 0/14 | 3 | 4/14 | 0 |
| D7 | 2/6 | 0 | 2/6 | 1 |

Trên cả 41 lượt, ML bắt 24, rule bắt 21: 10 lượt trùng nhau, **14 chỉ ML bắt được**, 11 chỉ rule bắt được. Đây là lý do giữ hai lớp song song. Tuy vậy, số D2/D3 ở bảng này sau đó bị phát hiện là **cao giả tạo** do lỗi lịch sử ngắn ở §3.4.

### 7.2 Ba vòng phát triển D2/D3

| Vòng | Thay đổi | Kết quả | Kết luận |
|---|---|---|---|
| 1 | Hiệu chỉnh trên benign mới | Trên tập PVE lưu sẵn: D2 3/7, D3 7/10 | Trượt |
| 2 | Bỏ feature nhìn lại, trộn tấn công vào benign | Trên 19 lượt chạy live đã lưu: D2 8/9, D3 7/10 | Lộ hai điểm mù |
| 3 | D2 còn 3 feature, D3 thêm phiên SSH không verdict | Cùng 19 lượt: D2 9/9, D3 10/10; 0 alert trên 3 ngày benign | **Chỉ là kiểm tra hồi quy** |

19 lượt đó đã nằm trong tập train vòng 3, còn 3 ngày benign đã được dùng để chọn model.

**Chạy live ngày 27–28/12** với bundle vòng 3, chi tiết ở [audit §10](./audits/pve-live-acceptance.md#10-kết-quả-chạy-thật-vòng-3):

| Phép đo | D2 | D3 |
|---|---:|---:|
| 24 lượt mới của 8 kiểu đã train | 12/12 | 12/12 |
| 9 lượt của 4 kiểu chưa từng train | 4/4 | 5/5 |
| Báo động giả trong 1,63 ngày sạch | 0 | 0 |

Cận trên 95% của báo động giả còn 2,27 lần/ngày. Độ khái quát ngoài lab chưa đo lại; model D2 vòng 2 chỉ đạt 1/2 với 18,5 báo động giả/ngày trên IoT-23.

### 7.3 LLM

Thiết kế ở §4 chạy trên PVE từ tối 28/12. Bằng chứng hiện có:

- **9 alert live mới:** 9/9 có bản triage hợp lệ, trễ trung vị 20,5 giây, 15/15 lần gọi được chấp nhận ngay. Đối chiếu nội dung lộ hai lỗi ở phần đo và prompt, đã sửa; xem [audit §10.4](./audits/pve-live-acceptance.md#104-triage-bản-mới).
- **22 alert live đã lưu** (12 `port_scan`, 10 `brute_force`) cùng log Zeek gốc: 22/22 được chấp nhận ở lượt chạy cuối. Đối chiếu từng tóm tắt với số đo không thấy chỗ sai. Người đối chiếu cũng là người thiết kế, nên chưa phải đánh giá độc lập.
- **Elasticsearch thật, cục bộ**, với đúng quyền mà `setup.sh` cấp: triage lần đầu, triage lại và bỏ qua ở lượt sau đều đúng.
- **Chưa biết LLM có hơn mẫu câu cố định không.** Phần lớn giá trị đến từ số đo do mã tính. Phiếu chấm mù A/B nằm ở `data/triage-review/review.md` (không vào git).

Số cũ để tham khảo, LLM cục bộ và prompt cũ: vòng 2 có 28/28 đúng định dạng, trễ trung vị 2 615 giây; vòng 3 có 38/38, trễ trung vị 149 giây.

## 8. Vấn đề phát hiện khi tổng hợp

Rút ra từ việc đọc mã và bundle vòng 3; các tài liệu trước chưa ghi.

### 8.1 `confidence` là hằng số

Hai bundle vòng 3 hiệu chỉnh trên 2,5 ngày benign. Với $F = 1$ và $m = 2$, cửa sổ chỉ thành alert khi điểm của ít nhất một model **vượt mọi** cửa sổ benign. Khi đó $p_{gộp}$ luôn bằng $2/(n+1)$:

| Detector | $n$ | α | $p_{gộp}$ nếu vượt mọi benign | $p_{gộp}$ nếu một benign bằng hoặc cao hơn | `confidence` của mọi alert |
|---|---:|---:|---:|---:|---:|
| D2 | 10 823 | 2,31e-4 | 1,85e-4 | 3,70e-4 | 0,9998 |
| D3 | 5 007 | 4,99e-4 | 3,99e-4 | 7,99e-4 | 0,9996 |

Hệ quả:

- **Analyst không xếp ưu tiên được:** mọi alert có `level = high` (đặt cứng) và cùng `confidence`.
- **LLM từng bị gợi ý sai** vì nhận `risk = 100` ở mọi alert. Đã bỏ khỏi prompt (§4.3).
- **Hiệu chỉnh mong manh:** một cửa sổ benign bất thường đủ nâng ngưỡng của model đó và làm giảm recall. Hiện tượng này đã gặp khi phát triển vòng 3.

Đề xuất: thu ít nhất 4 ngày benign hiệu chỉnh ($T \cdot F / m \ge 2$) để chịu được một cửa sổ bất thường. Thêm trường mức độ riêng dựa trên số đo hành vi, như số đích lỗi hoặc số lần sai mật khẩu.

### 8.2 Các điểm khác

| Vấn đề | Tác động | Đề xuất |
|---|---|---|
| ID detection không gồm dịch vụ và domain (`detection_doc_id` trong [`sink.py`](../../ndr/stream/sink.py)) | **Mất dữ liệu:** cửa sổ SSH và FTP của D3 cùng nguồn, cùng lúc ghi đè nhau; D7 cũng vậy với hai domain. Alert vẫn đúng nhưng không lần ngược được về detection bị đè | Đưa dịch vụ vào entity của D3, đưa mọi trường entity vào ID |
| Tài liệu alert không ghi `domain` | Khi bật D7, analyst và LLM không thấy domain nghi vấn | Ghi `domain` trong `alert_doc` |
| LightGBM của D7 dựa 93,7% vào `subdomain_rarity_mean` | Mọi domain không có trong baseline đều bị chấm gần 1, kể cả một truy vấn bình thường | Bỏ hoặc thay feature này rồi train lại; thu thêm benign không đủ |
| Số đo của triage chỉ có cho D2/D3, và `observed_from` luôn lùi 5 phút | Khi bật D5/D6, thời gian quan sát gửi cho LLM bị sai và LLM chỉ có giá trị feature | Lấy cửa sổ thật từ detection, thêm số đo cho từng kịch bản |
| `top_features` xếp theo độ quan trọng **toàn cục** của LightGBM | Mọi alert D3 hiện cùng ba feature, kể cả khi lý do khác. LLM không còn dùng chúng cho D2/D3 | Tính đóng góp theo từng cửa sổ (`pred_contrib` của LightGBM) |
| Hai alert liền nhau của cùng một đợt có cửa sổ chồng 5 phút | Số lần sai mật khẩu của hai alert **không cộng được** với nhau | Gom theo đợt tấn công thay vì khung 15 phút cố định |
| `ndr-ml-raw` không lập chỉ mục IP | Triage phải đọc log của mọi máy trong khoảng thời gian của alert; ổn ở lab, tốn ở mạng lớn | Ghi thêm `source.ip` khi lưu |
| Log FTP của Zeek ghi thiếu lần thử | Đợt thử 30 tài khoản chỉ có 10 dòng `530`, nên `ftp_failed_logins` là mức tối thiểu; feature của D3 cũng bị ảnh hưởng | Đối chiếu với log của máy chủ FTP |

## 9. Việc cần làm trước khi gọi là hoàn thành

1. **Nghiệm thu live D2/D3:** 24 lượt mới đã đạt. Còn thiếu benign sạch cho đủ 3 ngày, và thêm lượt của kiểu chưa từng train.
2. **Sửa §8.1 trước lần hiệu chỉnh kế tiếp**, vì nó quyết định cần thu bao nhiêu ngày benign.
3. **Đánh giá LLM:** chấm phiếu mù `data/triage-review/review.md`. Nếu LLM không hơn mẫu câu cố định thì bỏ LLM và giữ số đo. Không tính LLM vào recall hay báo động giả.
4. **D5, D6, D7:** giữ `hold`. D5 cần giảm báo động giả; D6 nên xét Isolation Forest riêng trước; D7 cần sửa feature (§8.2).
5. **Mạng khác PVE:** thu benign tại chỗ và hiệu chỉnh lại. Không mang ngưỡng PVE sang.

## 10. Tài liệu nào còn hiệu lực

| Chủ đề | Bản cũ | Hiện hành |
|---|---|---|
| Quan hệ rule và ML | Alert rule làm feature và cộng điểm rủi ro (02, 11) | Tách hoàn toàn |
| Gộp rủi ro D8 | Thang 0–100, cộng theo intel, tài sản (02 §7, 09 §8) | Chỉ gom alert ML; D8 còn trong đường legacy |
| Scorer mặc định | Heuristic (09 §5) | LightGBM và Isolation Forest; dự phòng là Isolation Forest |
| Guard | Điều kiện tối thiểu sau ngưỡng (09 §4.2) | Đã bỏ |
| Hiệu chỉnh | Isotonic (08 §6.1 ở `main`) | p-value theo benign mạng đích (09 §4, vẫn đúng) |
| Vận chuyển | Kafka, feature store, MLflow (02 §2.4) | Filebeat, Redis, một worker |
| Phản hồi | Tự động khi critical (02) | Chỉ analyst |
| LLM | API hoặc local, có RAG (02 §6.10) | Một endpoint ngoài được chỉ định, IP đổi bí danh, playbook tĩnh, số đo do mã tính |

**Nguồn gốc quyết định:** [đặc tả ba lớp](../superpowers/specs/2026-12-21-ndr-three-layer-design.md) · [nghiệm thu PVE](./audits/pve-live-acceptance.md) · [so sánh nguồn train D2/D3](./audits/d2-d3-training-sources.md) · [thiết kế ML v2](./09-ml-redesign.md) · [lab-v3](./11-lab-ml.md)

**Mã chính:** [`two_component.py`](../../ndr/two_component.py) (model và chấm điểm) · [`calibration.py`](../../ndr/features/calibration.py) (p-value) · [`stream/worker.py`](../../ndr/stream/worker.py) (stream) · [`llm/worker.py`](../../ndr/llm/worker.py) (triage) · [`llm/facts.py`](../../ndr/llm/facts.py) (số đo) · [`llm/provider.py`](../../ndr/llm/provider.py) (prompt và schema)

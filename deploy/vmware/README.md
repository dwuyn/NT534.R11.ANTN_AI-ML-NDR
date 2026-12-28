# Triển khai ML và LLM triage lên NDR VMware

Hướng dẫn thêm lớp ML (D2 quét cổng, D3 dò mật khẩu) và LLM triage vào hệ [`qth24/NDR`](https://github.com/qth24/NDR) đang chạy. Bối cảnh và tình trạng chung nằm ở [README gốc](../../README.md).

```mermaid
flowchart LR
  subgraph S[Sensor .130]
    Z[Zeek] --> F1[Filebeat hiện có]
    Z --> F2[Filebeat thứ hai]
  end
  subgraph M[ML VM .133, mới]
    R[Redis] --> W[Worker ML]
    T[Triage]
  end
  subgraph E[ELK .131]
    I1[(filebeat-*)]
    I2[(ndr-ml-*)]
  end
  F1 --> I1
  F2 --> R
  W --> I2
  I2 <--> T
  T <-->|HTTPS, IP đã đổi bí danh| X[LLM ngoài lab]
```

## 1. Thay đổi trên từng máy

| Máy | Thay đổi | Phần đang chạy |
|---|---|---|
| ML VM `192.168.230.133` | Máy mới, chạy 3 container | – |
| Sensor `.130` | Thêm một dịch vụ `filebeat-ndr-ml`, có registry riêng | Zeek, Suricata, Filebeat giữ nguyên |
| ELK `.131` | Mở cổng 9200 cho ML VM; thêm index `ndr-ml-*`, 2 API key, 1 role | `filebeat-*`, rule, Cases, `ndr-response` giữ nguyên |
| pfSense, máy nạn nhân | Không đổi | Giữ nguyên |

Alert ML **chỉ để analyst xem**. Không tạo rule Kibana từ `ndr-ml-alerts` và không gắn tag `ndr-auto-block`, `ndr-auto-block-dst` hay `ndr-alert-only` cho nó: `ndr-response` sẽ xử lý các tag này.

## 2. Hai giai đoạn

| Giai đoạn | Model | Dùng để | Được kết luận gì |
|---|---|---|---|
| A. Chạy thử | Hiệu chỉnh trên lab PVE | Kiểm tra đường đi từ sensor tới Kibana | Không có kết luận nào về độ chính xác |
| B. Chính thức | Hiệu chỉnh lại trên traffic VMware | Vận hành và báo cáo | Recall và báo động giả đo trên VMware |

Không bỏ qua giai đoạn B. Ngưỡng của model so mỗi cửa sổ với traffic bình thường của **chính mạng đó**, nên ngưỡng PVE có thể báo nhầm nhiều hoặc bỏ sót trên VMware.

**Đã kiểm chứng tới đâu.** Bộ file này đã diễn tập trên một máy ngày 2026-12-28 với Elasticsearch 9.5.6 (TLS), Filebeat 9.5.6 và log Zeek thật từ PVE phát lại theo thời gian thực. Chưa ai chạy trên các máy VMware thật.

## 3. Giai đoạn A: chạy thử

### 3.1 Tạo ML VM

- Ubuntu Server, 2 vCPU, 4 GB RAM, 40 GB đĩa. Trên PVE, ba container dùng tổng cộng dưới 200 MB RAM.
- Một card mạng trên VMnet3: `192.168.230.133/24`, gateway `192.168.230.2`, DNS `192.168.85.2`. Máy cần ra Internet để build image và gọi LLM.
- Đồng bộ giờ (NTP) như các máy khác.

```sh
sudo apt-get update
sudo apt-get install -y git curl jq openssl libgomp1 docker.io docker-compose-v2
sudo usermod -aG docker "$USER"      # đăng xuất rồi đăng nhập lại
curl -LsSf https://astral.sh/uv/install.sh | sh
sudo install -d -o "$USER" /opt/ndr
git clone -b lab-v3 https://github.com/dwuyn/NT534.R11.ANTN_AI-ML-NDR.git /opt/ndr/src
cd /opt/ndr/src && uv sync --frozen
```

### 3.2 Cho ML VM ghi vào Elasticsearch

Trên ELK (ufw đang chỉ cho sensor vào cổng 9200):

```sh
sudo ufw allow from 192.168.230.133 to any port 9200 proto tcp comment 'ES from ML VM'
```

Chép CA của Elasticsearch, là file `/etc/filebeat/http_ca.crt` trên sensor, về `/etc/ndr/http_ca.crt` trên ML VM. Kiểm tra từ ML VM:

```sh
curl --cacert /etc/ndr/http_ca.crt https://192.168.230.131:9200
```

Kết quả đúng là lỗi 401 dạng JSON: mạng và TLS đều thông, chỉ thiếu mật khẩu.

### 3.3 Bật worker và triage

```sh
cd /opt/ndr/src
uv run python scripts/promote_bundles.py deploy/bundles/round3/evidence-pve.json /opt/ndr/models-pve
cd deploy/vmware
MODEL_ROOT=/opt/ndr/models-pve ./setup.sh
```

Script hỏi hai thứ:

1. **API key LLM.** Hỏi riêng dwyn, không gửi qua Git. Bấm Enter để bỏ qua: alert vẫn ra, chỉ thiếu bản triage.
2. **Mật khẩu user `elastic`**, nằm trong `/root/.ndr-secrets` trên ELK. Script chỉ dùng để tạo template, index và API key quyền tối thiểu, không lưu lại.

IP khác mặc định thì đặt trước khi chạy lần đầu, ví dụ `MGMT_IP=... ES_URL=https://...:9200 MODEL_ROOT=... ./setup.sh`. Sau đó sửa trong `.env`.

### 3.4 Bật Filebeat thứ hai trên sensor

Chép `filebeat-ndr-ml.yml` và `filebeat-ndr-ml.service` từ thư mục này sang sensor, rồi chạy trên sensor:

```sh
sudo install -m 0600 filebeat-ndr-ml.yml /etc/filebeat/filebeat-ndr-ml.yml
sudo install -m 0644 filebeat-ndr-ml.service /etc/systemd/system/
sudo install -m 0600 /dev/null /etc/filebeat/ndr-ml.env
sudoedit /etc/filebeat/ndr-ml.env    # một dòng: NDR_REDIS_PASSWORD=<REDIS_PASSWORD trong .env của ML VM>
sudo systemctl daemon-reload
sudo systemctl enable --now filebeat-ndr-ml
systemctl is-active filebeat filebeat-ndr-ml
```

### 3.5 Hiện trong Kibana

- Tạo data view cho `ndr-ml-alerts`, `ndr-ml-triage`, `ndr-ml-detections` và `ndr-ml-health`, trường thời gian `@timestamp`.
- Gán thêm role `ndr_ml_analyst` (đã tạo sẵn) cho user `analyst`, nếu không user này không thấy index mới.

### 3.6 Kiểm tra

Trên ML VM, tại `/opt/ndr/src/deploy/vmware`:

| Lệnh hoặc nơi xem | Kết quả đúng |
|---|---|
| `docker compose ps` | `redis`, `worker`, `triage` đều `Up` (không có `triage` nếu bỏ qua key) |
| `docker compose logs worker` | Không có traceback |
| Kibana, `ndr-ml-health` mới nhất | `model_versions` có `scan` và `brute`; `scoring_errors`, `dead_letters` bằng 0. `missing_detectors` có D1, D5, D6, D7 là đúng |
| Kibana, `ndr-ml-raw` | Số bản ghi tăng dần |
| `docker compose logs --tail 1 triage` | `errors` và `exhausted` bằng 0 |

Rồi quét thử từ Kali LAN: `nmap -sT -Pn -n --top-ports 200 --scan-delay 1s 192.168.217.129`. Alert `port_scan` ra sau khoảng 3–4 phút, bản triage theo sau dưới một phút.

## 4. Giai đoạn B: hiệu chỉnh trên VMware

### 4.1 Thu traffic bình thường

Cần hai khoảng **không có tấn công nào**, kể cả tấn công thử:

| Khoảng | Tối thiểu | Nên có | Dùng để |
|---|---|---|---|
| Hiệu chỉnh | 3 ngày | 4–6 ngày | Đặt ngưỡng |
| Giữ riêng | 1 ngày | 3 ngày | Đếm báo động giả; script không dùng để đặt ngưỡng |

- Không cần liền nhau: có thể khai báo nhiều khoảng. Trong mỗi khoảng, các VM phải bật và có traffic; mất log quá 15 phút thì script từ chối.
- D3 chỉ học được khi có đăng nhập thật. Lên lịch SSH và FTP hợp lệ tới máy nạn nhân mỗi 10–15 phút, và vài lần gõ sai mật khẩu mỗi ngày. Không có thì D3 bị giữ lại với lý do "not enough benign traffic".
- Không đủ thời gian thì thêm `--fp-budget 2`: chấp nhận 2 báo động giả mỗi ngày và cần nửa số ngày tối thiểu.

### 4.2 Chạy tấn công thử

Sau khi thu xong, chạy ít nhất 5 lượt cho mỗi detector, xen lẫn traffic bình thường, cách nhau ít nhất 20 phút.

- **Tạm dừng phản hồi tự động trong lúc thử.** Nếu không, playbook chặn Kali LAN và pfSense chặn nguồn WAN sẽ cắt ngang lượt tấn công. Trên ELK: `sudo systemctl stop ndr-response`, thử xong thì `start` lại.
- D2 chỉ đếm kết nối **lỗi**, nên lượt quét phải chạm cổng đóng. D3 xét SSH và FTP.

Ghi mỗi lượt vào `attacks.csv`, giờ phải có múi giờ:

```csv
detector,source,start,end
D2,192.168.217.132,2027-01-09T10:00:00+07:00,2027-01-09T10:03:30+07:00
D3,192.168.217.132,2027-01-09T10:30:00+07:00,2027-01-09T10:36:00+07:00
```

### 4.3 Hiệu chỉnh, đo và duyệt

Chép thư mục `/opt/zeek/logs/` của sensor (các thư mục theo ngày, để nguyên file `.log.gz`) về `/opt/ndr/zeek-archive` trên ML VM, rồi:

```sh
cd /opt/ndr/src
uv run python scripts/calibrate_target.py \
  --zeek /opt/ndr/zeek-archive \
  --benign  2027-01-02T00:00+07:00/2027-01-06T00:00+07:00 \
  --holdout 2027-01-06T00:00+07:00/2027-01-09T00:00+07:00 \
  --attacks attacks.csv \
  --work /opt/ndr/calibration-20270109 \
  --out  /opt/ndr/models-20270109 \
  --environment vmware
```

Script in kết quả từng detector, từng báo động giả và từng lượt bị bỏ sót. Detector chỉ được duyệt khi bắt hết các lượt tấn công và báo động giả không vượt ngân sách (mặc định 1 lần/ngày).

| Kết quả | Việc cần làm |
|---|---|
| `PASS` | Sang bước 4.4 |
| `HOLD, not enough benign traffic` | Thu thêm, hoặc tăng `--fp-budget` |
| `HOLD, detected x/y` | Xem dòng `missed`. Kiểm tra giờ và IP trong `attacks.csv` trước, rồi mới kết luận model yếu trên mạng này |
| `HOLD, n false alerts` | Xem dòng `false alert` để biết máy nào gây ra. Nếu chạy lại với khoảng khác, phải đo trên khoảng giữ riêng **mới** |

Không sửa `metadata.json`, `SHA256SUMS` hay `evidence.json` bằng tay để qua bước duyệt.

### 4.4 Chuyển sang model mới

```sh
cd /opt/ndr/src/deploy/vmware
MODEL_ROOT=/opt/ndr/models-20270109 ./setup.sh
```

Script giữ nguyên các key đã có và chỉ khởi động lại worker. Ghi ngày, `evidence.json` và mốc bắt đầu vào báo cáo. Muốn quay lại model cũ thì chạy lại với `MODEL_ROOT` cũ.

## 5. Sự cố thường gặp

| Hiện tượng | Nguyên nhân thường gặp |
|---|---|
| Worker khởi động lại liên tục, log báo `calibration_source` hoặc `SHA256` | `MODEL_ROOT` không phải thư mục do `promote_bundles.py` hoặc `calibrate_target.py` tạo |
| `ndr-ml-raw` không tăng | Sai mật khẩu Redis, hoặc sensor không tới được `192.168.230.133:6379`. Xem `/var/log/filebeat-ndr-ml` trên sensor |
| Có alert nhưng không có triage | Key LLM sai hoặc mất Internet. Sau 5 lần lỗi, alert đó không tự thử lại |
| Alert cuối cùng ra rất muộn | Mạng đang im. Worker chờ log Zeek mới hơn rồi mới chốt cửa sổ, nên có traffic trở lại là alert ra |
| `curl` báo lỗi chứng chỉ | Sai file CA, hoặc `ES_URL` dùng tên hay IP không có trong chứng chỉ |

## 6. Dữ liệu gửi ra ngoài

Triage gọi `llm.sunnydev.qzz.io`. Mỗi alert gửi: thời gian, cổng, số đo, tên kịch bản và phần mềm client SSH. IP được đổi thành bí danh; không gửi log thô, tài khoản hay mật khẩu. Filebeat cũng bỏ tên và mật khẩu FTP trước khi đẩy vào Redis.

Không muốn gửi ra ngoài thì bỏ qua key LLM. Muốn dùng endpoint khác tương thích OpenAI: sửa `--base-url` và `--allow-host` trong `docker-compose.yml`, và `llm_url` trong `setup.sh`.

## 7. Gỡ bỏ

1. Sensor: `sudo systemctl disable --now filebeat-ndr-ml`.
2. ML VM: `docker compose --profile triage down -v` trong thư mục này.
3. ELK: xóa index `ndr-ml-*`, template `ndr-ml`, role `ndr_ml_analyst`, API key `ndr-ml-worker` và `ndr-ml-triage`, và luật ufw ở §3.2.

NDR hiện có không bị ảnh hưởng ở bước nào.

## 8. Giới hạn

- Chỉ D2 và D3. Các detector khác chưa đạt, lý do ở [README gốc](../../README.md#tình-trạng-hiện-tại).
- Quét chỉ chạm cổng mở có thể lọt. Quét hoặc dò mật khẩu chậm hơn vài lần mỗi 5 phút cũng có thể lọt.
- Triage trên VMware chưa đối chiếu với alert Suricata như trên PVE, vì ở đây alert Suricata nằm chung `filebeat-*` với log Zeek.
- `kibana-rule-ndr-ml-health.json` là rule cảnh báo mất heartbeat, tùy chọn và chưa thử trên Kibana thật.

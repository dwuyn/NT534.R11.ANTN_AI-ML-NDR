# NDR ba lớp trên PVE

Chạy cả ba lớp trong CT 220 trên traffic lab. Model và phạm vi phải theo [tiêu chí nghiệm thu](../../docs/ai-ml-ndr/audits/pve-live-acceptance.md).

```mermaid
flowchart LR
  V[vmbr1, traffic 5 máy lab] -->|span.sh| N[span0 của CT 220]
  N --> S[Suricata] --> FR[Filebeat] --> E[Elasticsearch]
  N --> Z[Zeek] --> FM[Filebeat] --> R[Redis] --> W[Worker ML] --> E
  E --> L[LLM triage] --> E
  L <-->|HTTPS, IP đã đổi bí danh| X[llm.sunnydev.qzz.io]
  E --> K[Kibana]
```

## Triển khai

Chỉ làm khi không có đợt thu benign nào đang chạy: cài đặt gây tải trên cùng máy.

1. Host PVE, thêm card sensor và tài nguyên cho CT 220:

   ```sh
   printf 'auto vmbr9\niface vmbr9 inet manual\n\tbridge-ports none\n\tbridge-stp off\n\tbridge-fd 0\n' > /etc/network/interfaces.d/ndr-span
   ifup vmbr9
   pct set 220 --memory 9216 --cores 4 --net1 name=span0,bridge=vmbr9,type=veth
   pct resize 220 rootfs +16G
   pct reboot 220
   # PVE không tự bật card không có IP.
   pct exec 220 -- sh -c 'printf "[Unit]\nBefore=docker.service\n[Service]\nType=oneshot\nExecStart=/sbin/ip link set span0 up promisc on\n[Install]\nWantedBy=multi-user.target\n" > /etc/systemd/system/span0-up.service && systemctl enable --now span0-up'
   install -m 0755 span.sh /usr/local/sbin/ndr-span
   install -m 0644 ndr-span.service /etc/systemd/system/
   systemctl enable --now ndr-span
   ```

2. Tại thư mục gốc repo, duyệt model theo tiêu chí §1. Bundle đang chạy trên PVE nằm trong [`deploy/bundles/round3`](../bundles/round3). Script từ chối bundle chưa hiệu chỉnh trên mạng đích, vượt ngân sách FP hoặc giảm recall:

   ```sh
   .venv/bin/python scripts/promote_bundles.py deploy/bundles/round3/evidence-pve.json models-live
   ```

3. Trong CT 220 (cần `docker compose`, `jq`, `openssl`, `curl`), với repo và `models-live` đã chép vào `/data`:

   ```sh
   MODEL_ROOT=/data/models-live ./setup.sh
   ```

   Script hỏi API key của endpoint LLM, kiểm tra key rồi lưu vào `.env.llm`. Đổi key: xóa file đó và chạy lại. Đổi model: thêm `LLM_MODEL=...` vào `.env` rồi chạy lại.

   Kibana ở cổng 5601, tài khoản `elastic`, mật khẩu trong `.env`. Có sẵn data view cho `ndr-ml-alerts`, `ndr-ml-triage`, `ndr-rule-suricata`.

4. Host PVE, bật traffic bình thường của lab (repo chép vào `/opt/ndr-live`):

   ```sh
   install -m 0644 ndr-benign-live.service /etc/systemd/system/
   systemctl enable --now ndr-benign-live
   ```

## Kiểm tra

- `docker compose ps`: `suricata`, `elasticsearch` phải `healthy`.
- `docker compose logs triage`: `errors`, `refresh_errors` và `exhausted` bằng 0. `refreshed` tăng khi một alert được triage lại sau khi ngừng lớn thêm. Alert đã `exhausted` (5 lần lỗi) không tự thử lại.
- `ndr-ml-health` mới nhất: `lag_sec` nhỏ, `dropped_late`, `scoring_errors`, `dead_letters` bằng 0.
- Alert ML ra sau khoảng 3 phút: worker chờ 120 giây cho log Zeek đến muộn rồi mới chốt cửa sổ. Rút ngắn `lateness_sec` làm mất log quét UDP, vì Zeek ghi chúng sau khoảng 60 giây.

## Tấn công kiểm tra

Trên host PVE, khi workload benign đang chạy. Đợt chạy khoảng 4–5 giờ và chạy tiếp được nếu bị ngắt:

```sh
python3 lab/pve/live_attacks.py --seed 20261226 --out /root/attacks.jsonl --dry-run
```

Bỏ `--dry-run` để chạy thật. Chấm điểm bằng `scripts/eval_live.py`.

## Giới hạn

- D2/D3 chỉ xét cửa sổ 5 phút. Quét chậm hơn vài kết nối mỗi 5 phút, hoặc kiểu quét khác hẳn tập train, có thể lọt.
- LLM chỉ mô tả cho analyst. Bộ kiểm tra chặn ID, IP, hành động ngoài danh sách và câu khẳng định đã chặn/cô lập, nhưng không phát hiện được mọi chi tiết sai; luôn đối chiếu với alert.
- Alert rút gọn được gửi ra ngoài lab. IP được đổi thành bí danh; thời gian, UID Zeek, số đo, tên rule và cổng thì không. Mất Internet hoặc endpoint lỗi thì alert vẫn có, chỉ thiếu bản triage.
- Số đo trong bản triage tính trên mọi traffic của máy nguồn trong khoảng thời gian của alert, gồm cả phần bình thường. `ftp_failed_logins` là mức tối thiểu vì Zeek ghi thiếu lần thử FTP.

## Gỡ bỏ

`docker compose down -v` trong CT 220, rồi `systemctl disable --now ndr-span ndr-benign-live` trên host. Không ảnh hưởng máy lab.

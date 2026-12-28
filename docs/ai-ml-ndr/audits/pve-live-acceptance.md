# Nghiệm thu D2/D3 trên PVE

Môi trường đích là lab PVE, không phải VMware. Tiêu chí ở §1–§3 chốt ngày 2026-12-24, khi đợt thu benign chưa xong và chưa có số FP nào. Kết quả và phạm vi kiểm chứng ở §4–§7.

Sửa cùng ngày, vẫn trước mọi kết quả: thêm khoảng cách theo máy nguồn và chỉ đo FP lúc sạch dư âm (§3). Lý do: đặc trưng D2/D3 nhìn lại 6 giờ; khi thử trên laptop, traffic bình thường của máy vừa tấn công vẫn bị báo sau khi tấn công kết thúc, nên giãn cách 20 phút làm recall của đợt sau cao giả tạo.

## 1. Chọn scorer trước khi chạy thật

Ứng viên cố định: D2 `public_only`, D3 `public_plus_pve`. Các nhánh khác chỉ để so sánh.

Dữ liệu: 12 block benign cuối của đợt thu (4 mạng × 3 vòng, 3 ngày quan sát), không dùng để fit hay hiệu chỉnh. FP đếm theo alert trong từng block rồi cộng. Báo thêm số FP khi chấm lại với lịch sử 6 giờ nối từ block trước, vì chạy thật luôn có lịch sử đó. Tấn công đã lưu chỉ để kiểm tra hồi quy vì đã dùng khi so sánh nguồn train.

1. **Đạt FP:** ≤ 3 alert trong 3 ngày (≤ 1/ngày). Luôn báo kèm khoảng tin cậy 95%.
2. **Không hồi quy:** trên tập PVE đã lưu, D2 không dưới 7/7 và D3 không dưới 10/10.
3. **LightGBM + Isolation Forest hay Isolation Forest riêng:** chọn Isolation Forest riêng (`m=1`) nếu nó đạt cả hai điều trên. Chỉ giữ LightGBM khi bản kết hợp đạt mà bản riêng không đạt.
4. Không bản nào đạt: detector giữ `hold`, không chạy thật.

## 2. Phạm vi chạy thật

- Sensor chỉ nhận traffic giữa `10.77.0.10–13` và `10.77.0.30`, cùng cách bắt gói với đợt thu (chiều vào `vmbr1`, mỗi gói một bản). Windows, Internet và `10.88.0.0/24` nằm ngoài phạm vi vì chưa hiệu chỉnh.
- Zeek dùng policy mặc định và JSON như lúc hiệu chỉnh. Lớp rule là Suricata + ET Open trên cùng traffic, ghi index riêng; ML không đọc.
- Alert chỉ để analyst xem. Không có phản hồi tự động.

## 3. Đợt tấn công kiểm tra

Chạy sau khi model đã khóa, trong lúc workload benign vẫn chạy. Mỗi biến thể 3 lần, các đợt cách nhau ít nhất 20 phút và **cùng một máy nguồn cách nhau ít nhất 6 giờ 5 phút** (khoảng 2 ngày cho 24 đợt). Trước đợt đầu tiên hệ thống chạy benign ít nhất 24 giờ. Không biến thể nào có trong tập train hay tập report cũ.

| Detector | Biến thể | Hành vi |
|---|---|---|
| D2 | `connect_ports` | `nmap -sT`, 200 cổng phổ biến, giãn 1 giây |
| D2 | `service_sweep` | SYN 6 cổng dịch vụ trên cả 5 máy, giãn 2 giây |
| D2 | `python_slow` | 40 cổng ngẫu nhiên, một kết nối mỗi 15 giây |
| D2 | `udp_ports` | `nmap -sU`, 50 cổng phổ biến |
| D3 | `ftp_slow` | sai mật khẩu FTP mỗi 15 giây, 40 lần, bằng `curl` |
| D3 | `ftp_users` | một mật khẩu FTP sai cho 30 tài khoản |
| D3 | `ssh_new_target` | `hydra` SSH vào máy service |
| D3 | `ssh_openssh` | 40 lần sai mật khẩu bằng client OpenSSH |

`ssh_openssh` được đưa vào dù biết trước Zeek không ghi `auth_success=false` với client này: đây là phép đo điểm mù, tính vào recall chung và báo thêm số không gồm nó.

Báo cáo gồm: số run bắt được theo biến thể với khoảng Wilson 95%; độ trễ từ lúc tấn công bắt đầu tới lúc alert ghi vào Elasticsearch; run chỉ ML bắt được, chỉ Suricata bắt được, cả hai; FP trên thời gian sạch, tức ngoài khoảng từ lúc một đợt bắt đầu tới 6 giờ 5 phút sau khi nó kết thúc. Alert khớp khi đúng nguồn, đúng scenario và cửa sổ chồng lên run. Alert còn lại trong thời gian chưa sạch không tính là FP nhưng phải liệt kê: dư âm của cùng nguồn, nguồn khác, hoặc sai scenario.

Triage: tỷ lệ alert có bản triage hợp lệ theo schema và thời gian xử lý. Triage không tính vào recall/FP.

## 4. Kết quả vòng 1: không đạt

Đợt thu xong ngày 2026-12-25: 30 block 6 giờ, đủ QC. Hiệu chỉnh 1 FP/ngày, đo trên 12 block cuối (3 ngày).

| Ứng viên cố định ở §1 | FP / 3 ngày | Tập PVE đã lưu | Isolation Forest riêng |
|---|---:|---:|---:|
| D2 `public_only` | 0 (≤ 1,23/ngày, 95%) | **3/7** | 0/7 |
| D3 `public_plus_pve` | 0 (≤ 1,23/ngày, 95%) | **7/10** | 0/10 |

FP khi nối lịch sử từ block trước cũng bằng 0. Cả hai trượt điều kiện không hồi quy, nên **giữ `hold` và không chạy thật**.

**Nguyên nhân.** Tấn công trong tập train bị cắt sát, chỉ có vài phút lịch sử, còn benign có lịch sử dài hơn. Model học độ dài lịch sử qua nhóm `lw_*` thay cho hành vi. Khi ghép chính các tấn công đã lưu vào giữa 6 giờ benign, D3 còn 0/10 và D2 còn 3/7. Vì vậy số 7/7 và 10/10 báo trước ngày này là cao giả tạo.

## 5. Vòng 2: ứng viên mới

Mở sau khi đã xem kết quả vòng 1. Giới hạn FP, recall, phạm vi (§2) và đợt tấn công (§3) giữ nguyên; chỉ đổi cách train và ứng viên.

- Bỏ mọi đặc trưng `lw_*` khỏi D2/D3, chỉ dùng hành vi trong cửa sổ 5 phút.
- Train bằng public + toàn bộ tấn công PVE đã lưu, cả bản gốc lẫn bản trộn vào traffic bình thường của cùng máy, thêm 6 block fit làm benign.
- Cả hai dùng bản kết hợp `m=2`, vì Isolation Forest riêng không bắt được run nào.

| Kiểm tra trên dữ liệu phát triển | D2 | D3 |
|---|---:|---:|
| Giấu từng kiểu khỏi train rồi thử bắt (tấn công trộn trong benign) | 22/34 | 40/40 |
| Kiểu yếu nhất khi bị giấu | quét ngang 0/8, quét chậm 6/10 | không có |
| Train đủ mọi kiểu (đã thấy khi train) | 34/34 | 40/40 |
| FP trên 12 block cuối | 1 / 3 ngày | 0 / 3 ngày |

**Các số này không phải kiểm chứng độc lập.** 12 block FP đã được xem nhiều lần khi so sánh cách train, và toàn bộ tấn công PVE đã nằm trong tập train. Kết luận chỉ dựa trên phần chạy thật: benign mới sau khi khóa model và 24 đợt tấn công ở §3.

**Sửa lịch chạy thật, 2026-12-26 11:00**, khi chưa đợt tấn công nào chạy và benign đang có 0 FP sau 10,6 giờ. Khoảng cách 6 giờ 5 phút ở §3 đặt ra vì model vòng 1 nhìn lại 6 giờ. Model vòng 2 không còn phần đó: ghép 9 kiểu tấn công (18 lượt) vào benign, mọi cửa sổ sau khi tấn công kết thúc có điểm giống hệt khi không có tấn công. Do đó:

- Các đợt cách nhau ít nhất 5 phút, cùng máy nguồn ít nhất 25 phút (đủ để không chung cửa sổ 5 phút hay nhóm alert 15 phút).
- Thời gian sạch để đo FP là ngoài khoảng từ lúc đợt bắt đầu tới 20 phút sau khi kết thúc.
- Bắt đầu tấn công ngay thay vì đợi đủ 24 giờ benign; phần benign còn lại đo tiếp sau đợt cuối, tổng vẫn ít nhất 24 giờ.

Số đợt, biến thể, thứ tự và cách tính khớp không đổi.

Model D2 không dùng được ngoài lab: trên IoT-23 còn 1/2 và 18,5 FP/ngày.

## 6. Kết quả chạy thật vòng 2

### 6.1 Chạy thật trên PVE

Chấm bằng `eval_live.py` trên Elasticsearch (alert ML, rule Suricata, triage) từ clean start `2026-12-26T00:22:34+07:00` đến `2026-12-26T15:47:00+07:00`. Cả 24/24 lượt tấn công ở §3 hoàn tất (`status=ok`), từ 11:03 đến 15:25. PVE dừng đột ngột lúc 15:47:05, không có bản ghi shutdown; khởi động lại lúc 23:36:59.

| Chỉ số | Kết quả |
|---|---:|
| Recall D2 | 9/12 (0,750; Wilson 95% 0,468–0,911) |
| Recall D3 | 9/12 (0,750; Wilson 95% 0,468–0,911) |
| D2 theo biến thể | `service_sweep` 0/3; `connect_ports`, `python_slow`, `udp_ports` 3/3 |
| D3 theo biến thể | `ssh_openssh` 0/3; `ftp_slow`, `ftp_users`, `ssh_new_target` 3/3; không tính `ssh_openssh` 9/9 |
| FP trên thời gian sạch | 0 `port_scan`, 0 `brute_force`; thời gian sạch 38 530 s (0,45 ngày); 0/ngày, khoảng tin cậy 95% trên [0; 8,27]/ngày |
| Alert ML / Suricata | ML-only 16, cả hai 2, chỉ Suricata 0, không bên nào 6 |
| Độ trễ alert (bắt đầu đợt → event.created) | trung vị 195,5 s; tối đa 223,1 s (n=18) |
| Triage | 28 alert, 28/28 hợp lệ; trễ trung vị 2 614,8 s |

Thời gian sạch 10,7 giờ chưa đủ tiêu chí 24 giờ/3 ngày; vì vậy FP 0 chưa đủ kết luận, cận trên 95% còn 8,27 alert/ngày. PVE dừng trước khi đo xong. Nguyên nhân dừng chưa xác định: ngay trước lúc dừng không có OOM (dùng 9,3 GB, còn trống 6,2 GB, swap 1,5 GB, `memory pressure full` bằng 0), không có kernel panic mới; `last` đã ghi các lần boot kiểu `crash` trước đó (từ tháng 10, trước khi lab chạy). Đây có thể là lỗi phần cứng hoặc hệ điều hành của máy PVE, không phải do OOM của model.

### 6.2 Đối chiếu trên log PVE đã lưu

Chấm lại hai bundle bằng đúng phiên bản mã tương ứng trên cùng snapshot Zeek của vòng 2. Snapshot cục bộ có 19/24 lượt dự kiến, cả 19 có nhãn `ok`. Một lượt được tính là phát hiện nếu có cửa sổ cảnh báo đúng detector, đúng máy nguồn và giao với thời gian của lượt đó.

| Detector | Bundle vòng 2 | Bundle vòng 3 | Khác biệt trên snapshot |
|---|---:|---:|---|
| D2 | 8/9 | 9/9 | `service_sweep`: 0/1 → 1/1 |
| D3 | 7/10 | 10/10 | `ssh_openssh`: 0/3 → 3/3 |

Bundle vòng 3 qua kiểm tra `SHA256SUMS` và được `load_models(..., ml_only=True)` chấp nhận. Các lượt trên snapshot đã dùng để phát triển vòng 3, nên đây là kiểm tra hồi quy, không phải recall độc lập. Không có cửa sổ cảnh báo không khớp nhãn trên snapshot, nhưng số đó không thay thế FP/ngày trên thời gian benign mới. Sau khi PVE khởi động lại, bundle vòng 3 đã được triển khai cho worker (`MODEL_ROOT=/data/models-live-r3`, ảnh worker xây lại, `load_models(..., ml_only=True)` chấp nhận); mốc clean start hiện tại và các lần đặt lại được ghi ở §9. 24 lượt tấn công mới (seed 20261227) lên lịch 01:15:00 28/12 (+07). Ba biến thể chưa từng train được chạy lúc 00:01–00:14 27/12 (§8) và ghi cùng file; timer dời từ 00:15 lên 01:15 để giữ ít nhất 24 giờ benign sạch sau dư âm của đợt chạy thử. **Chưa có kết quả live vòng 3.**

## 7. Vòng 3: sửa hai điểm mù của vòng 2

Trên snapshot ở §6, D2 bỏ sót `service_sweep` và D3 bỏ sót `ssh_openssh`.

- Trong thử nghiệm phát triển với hard negative, model D2 dùng 16 đặc trưng chấm một cửa sổ benign có hai đích lỗi cao hơn các cửa sổ quét đã lưu. Hiệu chuẩn có cửa sổ benign này làm giảm recall khi chấm lại snapshot. Đây là thử nghiệm hiệu chuẩn, không phải kết quả live của bundle vòng 2.
- D3 không có đặc trưng nào nhìn phiên SSH có `auth_attempts=0`; Zeek không ghi verdict cho client OpenSSH hiện đại, nên 40 lần sai mật khẩu chỉ tạo 40 phiên unresolved, các cửa sổ D3 có 0 lần thất bại và không bao giờ mở cảnh báo.

Thay đổi:

- D2 `zeek-ml-v1` chỉ còn 3 đặc trưng `scan_failed_targets`, `scan_failed_hosts`, `scan_failed_ports` (số đích lỗi phân biệt). Các đặc trưng cũ vẫn tính cho heuristic/audit nhưng không đi vào model học. D3 thêm `ssh_unresolved_count` (số phiên SSH không có verdict trong cửa sổ); `load_auth_records(include_unresolved=True)` chỉ dùng trong hợp đồng ML-only.
- Dữ liệu phát triển vòng 3: 30 block `result-v5` được bổ sung **4 đợt thử dịch vụ chết mỗi block** (cổng đóng 3306/8080 trên máy lab; 1–12 lần thử, 10% hai cổng cùng máy) trong train, calibration và holdout. Các block gốc đã có sẵn ~16 phiên SSH unresolved mỗi block (≈ tỷ lệ live 2,7 phiên/giờ), nên không bổ sung thêm unresolved; thử bổ sung gấp đôi đã tạo cụm 3 phiên/5 phút không có trong workload thật và gây 1 alert giả.
- Train vòng 3 thêm 9 lượt D2 và 10 lượt D3 cắt từ snapshot vòng 2 (kèm bản ghép vào block fit). Các lượt đó chỉ dùng để kiểm tra hồi quy, không dùng để kết luận recall độc lập.
- Workload benign live được thêm thử lại dịch vụ chết (curl cổng 3306/8080 đóng) để vừa tạo hard negative thật, vừa kiểm tra FP.

| Đo trên dữ liệu phát triển | D2 (3 đặc trưng) | D3 (10 đặc trưng) |
|---|---:|---:|
| Cửa sổ calibration / alpha | 10 823 / 2,31e-4 | 5 007 / 4,99e-4 |
| Alert trên holdout tăng cường (3 ngày) | 0 | 0 |
| Alert trên holdout sạch (3 ngày) | 0 | 0 |
| Run vòng 2 trên snapshot cục bộ | Xem §6 | Xem §6 |
| Run report PVE đã lưu, chấm trực tiếp | 7/7 (masscan 3, nmap_horizontal 4) | 10/10 (hydra_ftp 4, spray 4, success_after_fail 2) |
| Cửa sổ benign có lỗi/unresolved được chấm | 270 cửa sổ, 0 alert | 914 cửa sổ, 0 alert |
| Alert không khớp nhãn trên snapshot vòng 2 | 0 | 0 |

Giới hạn: D2 chỉ dùng số đích lỗi, nên quét chỉ toàn cổng mở (không sinh kết nối lỗi) có thể lọt; độ khái quát ngoài lab chưa đo lại (các số IoT-23 ở mục 5 thuộc model vòng 2 đầy đủ đặc trưng). Các block đánh giá đã được dùng để chọn model; bản tăng cường còn chứa hard negative tổng hợp. Để nghiệm thu vòng 3 cần log có nhãn chưa dùng để fit/chọn model và thời lượng benign mới đủ để đo FP theo tiêu chí ở §1–§3; kết quả sẽ được chấm sau đợt 28/12.

## 8. Biến thể chưa từng train

Bốn biến thể ngoài 8 kiểu của vòng 2/3 nằm trong `UNSEEN_VARIANTS` của `lab/pve/live_attacks.py`; chúng không có trong bất kỳ tập train nào và không làm đổi kế hoạch 24 lượt mặc định (`--suite acceptance`).

| Detector | Biến thể | Hành vi |
|---|---|---|
| D2 | `nc_sweep` | `nc -w 1` quét 20 cổng đóng trên `10.77.0.10` và `10.77.0.30`, cách 0,1 s |
| D2 | `nmap_fin` | `nmap -sF` quét FIN cùng 20 cổng và hai đích |
| D3 | `ssh_user_spray` | 20 tài khoản ngẫu nhiên, một mật khẩu sai, bằng client OpenSSH |
| D3 | `ftp_raw_slow` | socket Python gửi `USER`/`PASS` FTP 20 lần, cách 1,5 s |

Lệnh chạy thử: `python lab/pve/live_attacks.py --suite unseen --variants nc_sweep,ssh_user_spray,ftp_raw_slow --repeats 1 --seed 20261228 --gap 300 --out /root/ndr-live-attacks.jsonl`. Đã chạy 1 lượt mỗi biến thể đầu tiên (chưa chạy `nmap_fin`):

| Biến thể | Detector | Thời gian (+07) | Kết quả | Alert |
|---|---|---|---:|---|
| `nc_sweep` | D2 | 00:01:10–00:01:17 | 1/1 | 1 alert `port_scan` |
| `ftp_raw_slow` | D3 | 00:06:17–00:07:48 | 1/1 | 1 alert `brute_force` |
| `ssh_user_spray` | D3 | 00:12:49–00:13:50 | 1/1 | 2 alert `brute_force` (cửa sổ trượt) |
| `nmap_fin` | D2 | chưa chạy | — | — |

Trên 3 lượt: D2 1/1, D3 2/2; **ML-only 3, Suricata 0**; độ trễ alert trung vị 186,4 s, tối đa 261,6 s; 4 alert có 3 bản triage hợp lệ lúc chấm (trung vị 138,8 s). Một lượt/biến thể chỉ là thăm dò, không đủ để kết luận độ chính xác; trước khi chấm đợt 28/12 chưa có FP mới, thời gian sạch cho vòng 3 vẫn đang tích lũy.

## 9. Mở rộng D1/D5/D6/D7 (2026-12-27)

Theo yêu cầu vận hành lab, worker PVE được triển khai thêm D1, D5, D6, D7 (bỏ D4 malware). Bốn bundle `zeek-ml-v1` đã có sẵn từ lab-v3 được hiệu chỉnh lại trên 179 run benign report ngày 17–18/12 (7,46 ngày; không gồm tấn công), rồi ghép cùng D2/D3 trong root `models-live-all`. Với D6, QC nghiêm ngặt loại các run có log SMB thưa, nên hiệu chỉnh chấp nhận run benign có cờ QC cấu trúc; đây là ngoại lệ có chủ ý.

| Detector | Model | Recalibration (179 benign run) | Trạng thái live lúc 00:46 27/12 | Hệ quả |
|---|---|---|---:|---|
| D1 | `anomaly_iforest` | threshold 0,99528; 7 901 cửa sổ; F=5/ngày | 44 detection, 0 alert | Chỉ bổ trợ; chưa có recall độc lập |
| D5 | `beaconing_heuristic_iforest` | suspicion α 1,00e-4, confirmed α 4,98e-5; threshold 0,99995 | 217 detection, 0 alert (guard bật) | Lab-v3 report 2/4, FP 2,95/ngày; **chưa đạt hold** |
| D6 | `lateral_rule` | threshold 0,99383; 810 cửa sổ; α 6,17e-3 | 2 detection, 0 alert (guard bật) | Lab-v3 supervised 0/14, iforest riêng 4/14; **chưa đạt hold** |
| D7 | `dns_tunnel_lgbm` | threshold 0,99991; 53 441 cửa sổ; α 9,36e-5 | 36 detection, 0 alert mới (guard bật) | Lab-v3 report 2/6; ba alert giả cold-start trước khi bật guard |

- **Cảm biến và telemetry:** `span.sh` và bộ lọc Zeek/Suricata thêm `10.77.0.40` (Windows/SMB) và `10.88.0.20` (C2); `filebeat-ml` chuyển thêm `dns.log`, `smb_mapping.log`, `smb_files.log`, `dce_rpc.log`. Đã thử TCP 445/139 tới `.40` và một lượt `smbclient` labuser: Zeek tạo `smb_mapping.log`/`smb_files.log`, worker chấm D6 (2 detection).
- **Guard:** D5/D6/D7 được đánh dấu `live_emission_guard` trong metadata và `ndr/two_component.py` áp dụng guard tương ứng (D5 `beacon_guard`, D7 `dns_guard`, D6 theo các trường thực thi SMB/RPC). Guard là luật ngưỡng đếm, không phải ML. D2/D3 không dùng guard; 21 test `test_ml_only_contract.py` (contract/low-count) đạt. Trước khi bật guard, D7 tạo 3 alert giả `dns_tunneling` lúc 00:32–00:34 từ truy vấn bình thường `example.test`.
- **D7 chưa phân biệt được tấn công với benign trên live:** từ 00:43 đến 00:52, cả 25/25 cửa sổ `example.test` bình thường (1–3 truy vấn) có score 0,99996, vượt ngưỡng 0,99991 và bằng đúng score của lượt thử 30 truy vấn `exfil.test` lúc 00:48. Lỗi kéo dài suốt thời gian quan sát, không chỉ lúc khởi động. Alert 00:49 cho `10.77.0.11` có được vì `dns_guard` (≥ 10 tên con khác nhau) cho cửa sổ đó qua, nên không tính là ML phát hiện. Nguyên nhân ở §10.3.
- **D6 trượt `impacket-wmiexec` lúc 00:48:** `dce_rpc.log` có đủ `ExecMethod`, nhưng các cửa sổ tấn công chỉ đạt 0,933, dưới ngưỡng 0,99383 và thấp hơn một lượt `smbclient` liệt kê thư mục bình thường (0,99753, vượt ngưỡng, bị guard chặn).
- **D5 chưa thử tấn công thật:** 232 cửa sổ nền, 0 vượt ngưỡng.
- **Giới hạn của số lab-v3:** recall/FP trong bảng đo trước khi hiệu chỉnh lại. Tập benign ngày 17–18/12 nay đã dùng để hiệu chỉnh, nên bundle đang chạy chưa có số FP độc lập. Các bundle được hiệu chỉnh lại, không train lại phần LightGBM.
- **Mốc đo mới:** clean start đặt lại lúc `2026-12-27T00:52:37+07:00`; 24 lượt nghiệm thu D2/D3 vẫn hẹn `2026-12-28T01:15:00+07:00`. Worker báo `missing_detectors=[]`, `scoring_errors=0`, `model_versions` đủ 6 model; D1/D5/D6/D7 ở trạng thái **thí nghiệm/demo**, không được tính là đã nghiệm thu theo §1–§3.

## 10. Kết quả chạy thật vòng 3

### 10.1 24 lượt nghiệm thu

Chấm bằng `eval_live.py` từ clean start `2026-12-27T00:52:37+07:00` đến `2026-12-28T20:34:00+07:00`. Cả 24/24 lượt hoàn tất, từ 01:15 đến 05:33 ngày 28/12. Bundle D2/D3 trong `models-live-all` có hash trùng `models-live-r3`.

| Chỉ số | Kết quả |
|---|---:|
| Recall D2 | 12/12 (Wilson 95% 0,757–1,000) |
| Recall D3 | 12/12 (Wilson 95% 0,757–1,000) |
| FP trên thời gian sạch | 0 `port_scan`, 0 `brute_force` trong 1,63 ngày; khoảng tin cậy 95% [0; 2,27]/ngày |
| Alert ML / Suricata | ML-only 21, cả hai 3 (`udp_ports`), chỉ Suricata 0, không bên nào 0 |
| Độ trễ alert | trung vị 201,4 s; tối đa 250,5 s (n=24) |
| Triage (bản cũ, `qwen3-4b` cục bộ) | 38/38 hợp lệ; trễ trung vị 148,9 s; 12 lần trả lời bị từ chối rồi thử lại |

**Phạm vi của kết quả.** Đây là lượt chạy mới, nhưng tám biến thể đều đã có trong tập train vòng 3 (§7). Recall vì vậy chỉ nói về kiểu đã biết trong chính lab này. FP bằng 0 nhưng thời gian sạch chưa đủ 3 ngày như tiêu chí ở §1.

### 10.2 Biến thể chưa từng train

Thêm 6 lượt tối 28/12, sau khi chuyển worker về `models-live-r3`, ghi ở `/root/ndr-live-attacks-demo.jsonl`. Tính cả 3 lượt ở §8:

| Biến thể | Detector | Bắt được |
|---|---|---:|
| `nc_sweep` | D2 | 2/2 |
| `nmap_fin` | D2 | 2/2 |
| `ssh_user_spray` | D3 | 3/3 |
| `ftp_raw_slow` | D3 | 2/2 |

Suricata không sinh alert khớp ở lượt nào. Chín lượt vẫn là mẫu nhỏ, cùng lab và cùng máy nguồn.

### 10.3 D5, D6, D7 trong cùng thời gian

| Detector | Cửa sổ đã chấm | Vượt ngưỡng | Được báo động sau guard |
|---|---:|---:|---:|
| D5 | 52 696 | 2 | 2 |
| D6 | 6 | 0 | 0 |
| D7 | 8 658 | 7 856 | 1 (dư âm lượt thử `exfil.test` ở §9) |

- **D5:** cả hai alert `c2_beaconing` (02:35 và 05:20 ngày 28/12, đích `10.77.0.10:22`) là báo động giả, vì không có beacon nào được chạy.
- **D7:** LightGBM dựa 93,7% gain vào `subdomain_rarity_mean`, nên thực chất chấm "domain có trong baseline hay không". `example.test` không có trong baseline nên luôn nhận xác suất gần 1. Thay riêng feature này bằng giá trị của `microsoft.com`, xác suất giảm còn 7,6e-6; thay từng feature trong năm feature khác đã thử thì không đổi. Cần sửa feature rồi train lại.
- **D6:** LightGBM dựa 93,2% gain vào `lw21600_max_gap_ratio`, một feature nhìn lại 6 giờ cùng nhóm đã gây lỗi ở D2/D3 (§4).

D1, D5, D6, D7 trước đó được đặt `stage = production` bằng script riêng, không qua `promote_bundles.py`. Tối 28/12, worker được chuyển về `models-live-r3`, chỉ còn D2 và D3.

### 10.4 Triage bản mới

Thiết kế LLM mới (commit `3ed8ffb`, `8655739`) được triển khai tối 28/12. Trên 9 alert của 6 lượt ở §10.2: 9/9 hợp lệ, 15/15 lần gọi được chấp nhận ngay, trễ trung vị 20,5 s.

Đối chiếu nội dung lộ hai lỗi, đã sửa ở `8655739`: cổng đóng trong quét FIN bị đếm là "đã mở", và prompt gọi phiên SSH không có verdict là lần đăng nhập sai. Hai lượt chạy lại sau khi sửa cho nội dung khớp số đo.

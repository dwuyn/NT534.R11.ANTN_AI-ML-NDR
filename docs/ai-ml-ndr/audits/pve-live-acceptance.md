# Nghiệm thu D2/D3 trên PVE

Môi trường đích là lab PVE, không phải VMware. Tiêu chí ở §1–§3 chốt ngày 2026-12-24, khi đợt thu benign chưa xong và chưa có số FP nào. Kết quả ghi ở §4; không sửa tiêu chí sau khi xem số.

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

## 6. Kết quả chạy thật

Chưa có.

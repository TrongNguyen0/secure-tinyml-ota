# Lịch sử thay đổi

Ghi theo thứ tự thời gian, mới nhất ở trên cùng. Mỗi mục có: **làm gì**, **vì sao**, và **lỗi nào đã phát hiện, sửa
ra sao**. Phần lỗi là tư liệu tốt cho chương "Kiểm thử" của báo cáo.

---

## 2026-11-01 — Giai đoạn 1: kiểm thử đầu-cuối, đo đạc, tài liệu

### Thêm

- **Thiết bị giả lập** (`tools/device_sim.py`): chạy đúng giao thức cập nhật của firmware bằng Python, dùng để demo
  và kiểm thử khi chưa có phần cứng.
- **Test đầu-cuối** (`tests/e2e/run_e2e.py`): Caddy của pi-server + máy chủ fota thật trong Docker (chỉ mở
  `127.0.0.1`), khóa ký dùng một lần, ảnh firmware ESP-IDF thật; 22 kiểm tra gồm 8 kịch bản cập nhật/tấn công.
- **Test Python** (`tests/python`): đặc trưng, gói mô hình, bộ đọc khung serial, ký/phát hành, chặn sai phiên bản
  firmware, chia dữ liệu theo phiên, ROC-AUC.
- **`scripts/test_all.sh`**: chạy toàn bộ kiểm thử bằng một lệnh (~1.5 phút khi đã có cache).
- **Đo thời gian xử lý mỗi cửa sổ** (đặc trưng + suy luận) trên thiết bị, gửi trong telemetry (`proc_us`), hiển thị
  trên dashboard; log khởi động in dung lượng arena. Phục vụ chỉ tiêu "độ trễ suy luận" của báo cáo.
- `requirements.txt` khóa phiên bản; thêm `esptool` để nạp firmware từ Windows.
- **README.md**: hệ thống chạy như thế nào, chức năng, cách dùng từng bước, giao thức, bảo mật, kết quả, cách đo.

### Lỗi phát hiện và đã sửa

| # | Lỗi | Phát hiện bởi | Hậu quả nếu không sửa | Cách sửa |
|---|---|---|---|---|
| 8 | ROC-AUC tính sai khi có **điểm số bằng nhau** (cho 0.75 thay vì 0.5) | Test Python | AUC trong báo cáo sai; mô hình int8 hay cho điểm trùng nhau | Dùng hạng trung bình cho các giá trị trùng |
| 9 | Bộ giả lập dùng giới hạn 1 MB cho cả firmware (vùng thật là 3 MB) | Test đầu-cuối | Kết quả test sai | Giới hạn riêng theo `partitions.csv` |

---

## 2026-11-01 — Giai đoạn 1: dựng toàn bộ hệ thống

### Thêm

- **Thiết kế** (`docs/DESIGN.md`): bài toán, kiến trúc, phần cứng thống nhất, 2 giai đoạn, chỉ tiêu đo.
- **Lõi C dùng chung** (`firmware/esp32s3/components/core`), chạy được cả trên chip lẫn trên PC để kiểm thử:
  - `vibe_features.c`: trích 105 đặc trưng rung động (FFT 1024 điểm tự viết, 32 dải tần × 3 trục, RMS, kurtosis,
    đỉnh).
  - `manifest.c`: kiểm chữ ký ECDSA P-256 **trước**, rồi mới phân tích manifest dạng `key=value`; luật cài đặt (chỉ
    nhận bản mới hơn, đúng loại thiết bị, đúng phiên bản firmware và đặc trưng, vừa kích thước).
  - `package.c`: định dạng gói mô hình (mô hình + chuẩn hóa + ngưỡng + mẫu golden), kiểm tra biên đầy đủ.
  - `store.c`: kho mô hình A/B chịu mất điện, chuyển đổi nguyên tử, tự quay về bản trước nếu bản đang dùng hỏng.
- **Suy luận** (`components/infer`): TensorFlow Lite Micro, mô hình int8, golden self-test.
- **Driver ADXL345** (`components/adxl345`): SPI 5 MHz, 3200 Hz, FIFO stream + ngắt watermark, phát hiện tràn FIFO.
- **Firmware ứng dụng** (`main/`): cảm biến → cửa sổ trượt → đặc trưng → điểm bất thường; OTA firmware (ota_0/ota_1 +
  rollback của bootloader) và OTA mô hình; tự kiểm tra sau cập nhật; telemetry; sự kiện cập nhật; BLE (trạng thái,
  cấu hình có giới hạn thời gian); chế độ thu dữ liệu thô.
- **ML** (`ml/`): trích đặc trưng tham chiếu, dữ liệu giả lập, huấn luyện autoencoder, lượng tử hóa int8, đóng gói,
  thu dữ liệu thật qua serial.
- **Công cụ** (`tools/`): tạo khóa, phát hành có ký số, đẩy lên Pi qua SSH, cấu hình thiết bị qua BLE.
- **Máy chủ** (`server/fota`): dự án pi-server; Caddy phát file cập nhật tĩnh; FastAPI nhận telemetry/sự kiện, quản
  lý token thiết bị, dashboard có mật khẩu.
- **Kiểm thử**: test C trên PC (với AddressSanitizer/UBSan), test suy luận với đúng mã nguồn TFLM của firmware, test
  Python cho server, build firmware bằng ESP-IDF 5.5.6 trong Docker.

### Quyết định thay đổi so với bản thiết kế

| Thiết kế ban đầu | Thực tế | Lý do |
|---|---|---|
| Manifest dạng JSON | Dạng `key=value` | Bộ phân tích C nhỏ, chặt, không cần thư viện JSON trên chip; vẫn dễ đọc |
| FFT bằng esp-dsp | FFT tự viết (~30 dòng) | Cùng một mã chạy trên PC để so khớp với Python; esp-dsp để tối ưu ở GĐ2 nếu cần |
| `CONFIG_SECURE_SIGNED_APPS_NO_SECURE_BOOT` | Firmware được xác thực bằng manifest ký số + SHA-256 | Một cơ chế duy nhất cho cả firmware lẫn mô hình, không cần thêm khóa RSA lúc build; secure boot phần cứng để GĐ2 |
| Dashboard chỉ qua Tailscale | Dashboard qua HTTPS + mật khẩu admin | pi-server đưa mọi request qua tunnel nên Caddy không phân biệt được Tailscale |
| `bodylog` phải bỏ qua nội dung nhị phân | Không cần sửa pi-server | File cập nhật do Caddy phát trực tiếp, không đi qua app |
| Phân vùng `storage` 7.8 MB | Bỏ | GĐ1 không ghi log cục bộ; để trống cho GĐ2 |

### Lỗi phát hiện và đã sửa

| # | Lỗi | Phát hiện bởi | Hậu quả nếu không sửa | Cách sửa |
|---|---|---|---|---|
| 1 | Kho A/B có thể **ghi đè vùng đang chạy** khi vùng active bị hỏng và thiết bị đang chạy vùng `prev` | Rà soát code | Lần cập nhật kế tiếp xóa chính mô hình đang chạy | `store_begin/commit` nhận vào vùng *đang chạy thật*; test kiểm tra không bao giờ ghi vào vùng đó |
| 2 | Kiểm tra NaN trong self-test có thể bị ghi đè ở vòng lặp sau | Rà soát code | Mô hình cho ra NaN vẫn có thể qua self-test | Gặp NaN là trả lỗi ngay |
| 3 | Server trả **lỗi 500** khi thiết bị gửi `NaN` | Test server | Gói tin xấu làm server báo lỗi nội bộ | Trả 422 mà không lặp lại dữ liệu đầu vào |
| 4 | `features.h` **trùng tên** với `<features.h>` của glibc | Build test C | Không biên dịch được trên Linux | Đổi tên thành `vibe_features.h` |
| 5 | `package.h` thiếu `extern "C"` | Build firmware (lỗi link) | Không link được | Thêm `extern "C"` |
| 6 | **Hủy interpreter TFLM sau khi đã unmap mô hình** khỏi flash | AddressSanitizer (test suy luận) | Chip **crash** ở lần cập nhật mô hình sau một lần khởi động có mô hình lỗi | Luôn `infer_unload()` trước khi unmap; ghi quy tắc vào `infer.h` |
| 7 | Mô hình **báo nhầm 34–100%** trên phiên "bình thường" mới (F1 = 0.9997 trên tập test nhưng tập test quá nhỏ) | So sánh trên dữ liệu seed mới | Báo động giả liên tục khi chạy thật | Tăng từ 12 lên 40 phiên bình thường, biên ngưỡng 1.2 → 1.5; kiểm chứng: 0% báo nhầm, 100% phát hiện trên dữ liệu mới |

**Bài học từ lỗi 7:** điểm số trên tập test nhỏ dễ đánh lừa. Với dữ liệu thật, cần **≥ 30 phiên bình thường** thu ở
nhiều ngày, nhiều tốc độ; và đó cũng là lý do cần cập nhật mô hình từ xa: hiệu chỉnh lại khi thiết bị đã lắp đặt.

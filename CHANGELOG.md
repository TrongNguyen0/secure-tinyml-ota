# Lịch sử thay đổi

Ghi theo thứ tự thời gian, mới nhất ở trên cùng. Mỗi mục có: **làm gì**, **vì sao**, và **lỗi nào đã phát hiện, sửa
ra sao**. Phần lỗi là tư liệu tốt cho chương "Kiểm thử" của báo cáo.

---

## 2026-11-01 — Lần chạy CI đầu tiên trên GitHub

Repo được đẩy lên GitHub (private, `TrongNguyen0/secure-tinyml-ota`). CI chạy trên máy Ubuntu sạch, khác hẳn máy
Windows dùng khi phát triển, và cả 3 job đều lỗi:

| # | Lỗi | Phát hiện bởi | Hậu quả nếu không sửa | Cách sửa |
|---|---|---|---|---|
| 19 | Test e2e tạo thư mục `data/` với uid của người chạy (1001 trên máy CI), còn container fota chạy với uid 1000: app không mở được `fota.db`, container khởi động lại liên tục, lệnh `exec` bị kill (mã 137). Docker Desktop trên Windows không kiểm quyền nên không lộ ra | CI Linux | E2e không chạy được trên mọi máy Linux có uid khác 1000 (trên Pi thì đúng, vì user mặc định là 1000) | `run_e2e.py` truyền uid hiện tại qua `FOTA_UID` (compose đã hỗ trợ sẵn) |
| 20 | Hết dung lượng đĩa: image ESP-IDF + TensorFlow + 2 bản build firmware (giai đoạn 2), và image Zephyr CI (job STM32) vượt ~14 GB trống của máy CI | CI | CI luôn đỏ | Bước đầu mỗi job xóa Android SDK, .NET, GHC, CodeQL có sẵn trên runner (~30 GB) |

---

## 2026-11-01 — Giai đoạn 2 (Đồ án tốt nghiệp)

### Tổ chức

- Repo tách thành `giai-doan-1/` (Đồ án 2, giữ nguyên, tự chạy độc lập) và `giai-doan-2/` (bắt đầu từ bản sao của
  GĐ1 rồi mở rộng). CHANGELOG và thiết kế dùng chung ở thư mục gốc. Lịch sử git được giữ nguyên.

### Thêm

- **Manifest v2: CBOR + COSE_Sign1 (ES256)**, khóa số nguyên kiểu IETF SUIT, manifest và chữ ký nằm trong **một file
  `.cose`** nên đổi tên là nguyên tử (hết trường hợp lệch cặp `.txt`/`.sig` của GĐ1). Thêm trường delta,
  `secure_version` và loại `node` (STM32). Bộ đọc/ghi CBOR tối giản (`core/cbor.c`) có kiểm biên, giới hạn độ sâu,
  từ chối độ dài vô định.
- **Định danh thiết bị:** khóa ECDSA P-256 sinh trên chip (NVS, mã hóa bằng HMAC eFuse ở cấu hình bảo mật). Mọi request
  được ký (`X-Device-Id/X-Counter/X-Signature`); bộ đếm đặt trước 256 giá trị để không ghi flash mỗi request mà vẫn
  không lặp sau khi khởi động lại. Máy chủ tăng `last_counter` nguyên tử, nên request phát lại luôn bị từ chối. Bỏ
  token của GĐ1.
- **Cập nhật delta** bằng detools 0.53.0 (bsdiff + heatshrink, áp dụng dạng streaming): patch còn 1.6–1.8 % kích thước.
  Kiểm cả hash của patch lẫn hash của ảnh kết quả. Bản gốc phải khớp SHA-256 của bản đang chạy, nếu không thì tải bản
  đầy đủ.
- **Đường cài đặt chung** (`main/install.c`) cho firmware và mô hình, full hoặc delta, từ Wi-Fi hoặc BLE.
- **BLE OTA**: dịch vụ GATT (ctrl/data/status), bộ nhận `core/blexfer.c` kiểm manifest trước byte payload đầu tiên,
  offset phải liên tục; công cụ `tools/ble_update.py` đo thời gian và tốc độ.
- **Rollout canary**: kênh stable + candidate; chọn thiết bị theo hash xác định (theo % và nhóm), tự dừng khi tỉ lệ
  thất bại vượt ngưỡng, widen, promote. App chỉ đọc `artifacts/`.
- **Bộ phân loại kiểu lỗi** (int8, gói mô hình v2 chứa 2 mô hình + nhãn + lớp kỳ vọng của mẫu golden), **hiệu chỉnh
  ngưỡng tại chỗ** (`cmd=calibrate`), **phát hiện drift** (Page-Hinkley); sự kiện `calibration`/`drift` lên máy chủ.
- **Nút STM32** (`firmware/stm32-node`): Zephyr v4.4.2 + MCUboot (sysbuild, ECDSA P-256), SMP qua UART, tự kiểm tra
  rồi mới tự xác nhận ảnh. ESP32-S3 làm gateway (`main/node.c`, `core/smp.c`).
- **Đo năng lượng**: STM32 đọc INA219 ~500 Hz + chân đánh dấu từ ESP32; `tools/energy.py` tính mJ cho từng lần cập nhật.
- **Cấu hình bảo mật** (`sdkconfig.secure`): Secure Boot v2 (RSA-3072), Flash Encryption (vùng mô hình `encrypted`),
  NVS encryption (HMAC eFuse), anti-rollback eFuse; `scripts/build_secure.sh` build và kiểm chữ ký.
- **Kiểm thử**: fuzz 220 000 đầu vào biến đổi; đối chiếu chéo C ↔ Python (chữ ký request với `reqsig.py` của máy
  chủ, khung SMP với thư viện `smp`); e2e có đội 10 thiết bị giả lập và rollout; **CI GitHub Actions** cho cả 2 giai đoạn.
- Tài liệu: `giai-doan-2/README.md`, `giai-doan-2/docs/SECURITY-EVAL.md` (18 kiểu tấn công), README tổng.

### Quyết định thiết kế

| Vấn đề | Quyết định | Lý do |
|---|---|---|
| Bộ phân loại học cả lớp "normal" | **Phân tầng**: autoencoder quyết định bất thường, bộ phân loại chỉ chọn kiểu lỗi, độ tin cậy thấp thì `unknown` | Xem lỗi 10 |
| Flash Encryption yêu cầu ghi căn 16 byte | HAL của kho mô hình gom dữ liệu thành khối 16 byte, kho có thêm bước `flush` trước khi kiểm hash | Dữ liệu từ HTTP/BLE đến với kích thước bất kỳ; `flush` cũng được đưa vào bài test cắt điện |
| Xóa 1.3 MB trước khi ghi firmware | `OTA_WITH_SEQUENTIAL_WRITES` (xóa dần) | Xóa một lần chặn luồng BLE nhiều giây, rớt kết nối |
| Bootloader bảo mật 44 KB > 0x8000 | Bảng phân vùng riêng ở 0x10000 (`partitions_secure.csv`) | Phát hiện khi build cấu hình bảo mật |
| Promote rollout | Chỉ đổi trạng thái trong DB; stable = bản mới nhất giữa file stable và rollout đã promote | Giữ thuộc tính "app không ghi `artifacts/`" (mount chỉ đọc) |
| detools không có bản dựng cho Windows | Tạo patch trong Docker (`tools/delta.py` tự gọi) | Không bắt người dùng cài MSVC |
| ESP32-S3 không có khối ECDSA phần cứng | Khóa thiết bị ECDSA bằng phần mềm, bảo vệ lúc lưu bằng NVS encryption (HMAC eFuse) | Khối DS của S3 chỉ hỗ trợ RSA, chậm và quy trình nạp phức tạp hơn; vẫn đạt "khóa không rời chip" |

### Lỗi phát hiện và đã sửa

| # | Lỗi | Phát hiện bởi | Hậu quả nếu không sửa | Cách sửa |
|---|---|---|---|---|
| 10 | Bộ phân loại 3 lớp (có "normal") nhầm **238/496** cửa sổ "loose" thành "normal" dù autoencoder bắt 100 %; thêm trọng số lớp còn tệ hơn (88 %) | Ma trận nhầm lẫn khi huấn luyện | Báo sai loại lỗi, che mất lỗi thật | Phân tầng (xem trên): độ chính xác 100 % trên 992 cửa sổ lỗi |
| 11 | `smp_rsp_upload` tính `len - 8` trước khi kiểm `len < 8` | Rà soát code | Phép tính con trỏ không xác định với phản hồi quá ngắn | Kiểm độ dài trước |
| 12 | Bộ ghép dòng SMP nhầm "chưa đủ dữ liệu" với "rác base64" | Rà soát code | Treo chờ mãi với dữ liệu hỏng | Viết lại: rác thì bỏ, thiếu thì chờ |
| 13 | Test fuzz chia cho 0 khi gói bị cắt còn 32 byte | UBSan | (lỗi của test) | Sửa điều kiện |
| 14 | Dashboard hiện đường dẫn `vibe-s3\model.cose` trên Windows | Test máy chủ | Chỉ ảnh hưởng hiển thị trên Windows | `as_posix()` |
| 15 | `promote` ghi vào `artifacts/` đang mount chỉ đọc | Test đầu-cuối | Không promote được trên Pi | Promote chỉ đổi DB (xem trên) |
| 17 | Board NUCLEO-L476RG không có phân vùng flash: MCUboot không cấu hình được | Build Zephyr | Không build được nút | Khai báo bố cục 64 K/448 K/448 K/32 K/32 K cho cả MCUboot và app |
| 18 | `MCUMGR_TRANSPORT_UART` bị Kconfig **âm thầm tắt** (thiếu `UART_MCUMGR`): build vẫn thành công | Đọc cảnh báo Kconfig | Nút **không nhận được cập nhật nào** | Bật `CONFIG_UART_MCUMGR`, kiểm `.config` sau build |
| 16 | Thống kê rollout lọc sự kiện theo **thời gian** (`ts >= created`): một lần e2e bản canary hỏng đến 4/8 thiết bị mà không tự dừng; chạy lại 3 lần đều đúng | Test đầu-cuối (chập chờn) | Đồng hồ nhảy lùi (NTP, máy ảo đồng bộ lại) làm sự kiện mới không được đếm, nên đợt hỏng không dừng | Lọc theo **id sự kiện** (tự tăng, không phụ thuộc đồng hồ); e2e in log máy chủ khi có kiểm tra thất bại |

**Ghi chú về patch hỏng:** khoảng 9–18 % patch bị lật 1 byte ngẫu nhiên vẫn cho ra đúng ảnh mới, vì byte đó nằm ở
vùng không mang thông tin (đệm cuối luồng nén). Điều này vô hại: thiết bị kiểm hash của patch và của ảnh kết quả, và
không trường hợp nào gây crash.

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

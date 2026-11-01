# Secure TinyML OTA

**Hệ thống giám sát rung động bằng TinyML trên ESP32-S3, cập nhật an toàn firmware và mô hình AI từ xa qua máy chủ Raspberry Pi 5**

*Secure Over-the-Air Update of Firmware and TinyML Models for Vibration Anomaly Detection on ESP32-S3 with a Self-Hosted Raspberry Pi 5 Server*

|                |                                                                                                         |
| -------------- | ------------------------------------------------------------------------------------------------------- |
| Chuyên ngành | Hệ thống nhúng và IoT                                                                               |
| Nhân sự      | 2 sinh viên                                                                                            |
| Giai đoạn 1  | Đồ án 2: 8 tuần, làm phần lõi chạy được từ đầu đến cuối (end-to-end)                   |
| Giai đoạn 2  | Đồ án tốt nghiệp: hoàn thiện, đào sâu bảo mật phần cứng, BLE OTA, nhiều loại thiết bị |

---

## 1. Bài toán

Thiết bị IoT chạy AI ở biên (TinyML) cần **được cập nhật suốt vòng đời**:

- Cập nhật **mô hình**: huấn luyện lại khi dữ liệu thực tế thay đổi, thêm loại lỗi mới.
- Cập nhật **firmware**: vá lỗi, thêm tính năng.

Cập nhật không an toàn thì kẻ tấn công cài được firmware hoặc mô hình giả. Cập nhật không bền vững thì thiết bị
"chết" khi mất điện giữa chừng.

Đề tài xây dựng một hệ thống hoàn chỉnh gồm ba phần:

1. **Thiết bị ESP32-S3** đo rung động động cơ/quạt và phát hiện bất thường bằng mô hình TinyML chạy ngay trên chip.
2. **Cơ chế cập nhật an toàn** cho cả firmware lẫn mô hình:
   - ký số, kiểm tra toàn vẹn
   - chống hạ cấp phiên bản
   - tự kiểm tra trước khi dùng bản mới
   - tự quay về bản cũ khi lỗi (rollback)
3. **Máy chủ Raspberry Pi 5** (dựa trên [pi-server](https://github.com/TrongNguyen0/pi-server)):
   - phát bản cập nhật
   - thu kết quả từ thiết bị
   - dashboard theo dõi

### Điểm mới

| # | Đóng góp                                                                       | Ý nghĩa                                                                                                                        |
| - | --------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| 1 | **Cập nhật riêng mô hình**, tách khỏi firmware                       | Gói mô hình ~20–200 KB so với firmware ~1 MB: nhanh hơn, tốn ít năng lượng hơn (đo và so sánh)                    |
| 2 | **Mô hình mang theo mẫu kiểm tra (golden samples)** trong gói đã ký | Thiết bị chạy thử mô hình mới trên các mẫu chuẩn; sai lệch → tự quay về mô hình cũ                             |
| 3 | **Không tin máy chủ** (server-untrusted)                                 | Khóa ký chỉ nằm trên máy của nhóm, Pi chỉ phát file đã ký. Pi bị chiếm quyền cũng không cài được bản giả |
| 4 | **Chịu mất điện giữa chừng**                                          | Ghi vào vùng nhớ dự phòng, chuyển đổi nguyên tử; kiểm chứng bằng thí nghiệm rút điện                           |

---

## 2. Kiến trúc tổng thể

```
 ┌──────────── Máy của nhóm (OFFLINE) ────────────┐
 │  huấn luyện mô hình (Python/TensorFlow)          │
 │  đóng gói + KÝ SỐ firmware & mô hình (khóa riêng)│
 └───────────────┬────────────────────────────────┘
                 │ scp qua Tailscale (chỉ file đã ký)
                 ▼
 ┌──────── Raspberry Pi 5 — pi-server, dự án projects/fota ────────┐
 │  /fota/manifest   → manifest đã ký mới nhất                     │
 │  /fota/artifacts/ → file firmware / mô hình (tĩnh, theo sha256) │
 │  /fota/telemetry  ← kết quả, phiên bản, sự kiện cập nhật        │
 │  dashboard (chỉ qua Tailscale) · SQLite trên SSD                 │
 └───────────────┬────────────────────────────────────────────────┘
                 │ HTTPS qua Cloudflare Tunnel (Wi-Fi)
                 ▼
 ┌──────────────── ESP32-S3 (ESP-IDF, FreeRTOS) ───────────────────┐
 │  ADXL345 ─SPI─▶ FFT (esp-dsp) ─▶ TinyML (TFLite Micro, int8)    │
 │        ─▶ điểm bất thường ─▶ telemetry                           │
 │  OTA firmware: ota_0/ota_1 + rollback                            │
 │  OTA mô hình: model_a/model_b + kiểm chữ ký + golden self-test    │
 │  BLE: trạng thái, cấu hình Wi-Fi/URL (GĐ1) · BLE OTA (GĐ2)       │
 └───────────────┬──────────────────────────────────────────────────┘
                 │ UART (Giai đoạn 2)
                 ▼
        STM32 Nucleo (Zephyr + MCUboot): nút thứ hai, được cập nhật qua ESP32-S3
```

---

## 3. Phần cứng thống nhất

Chốt một bộ phần cứng dùng xuyên suốt cả hai giai đoạn. Giai đoạn 2 chỉ **thêm**, không thay.

### 3.1 Danh sách

| Thành phần                    | Chọn                                                                                                               | Số lượng | Giai đoạn    | Lý do                                                                                                                                                                                                      |
| ------------------------------- | ------------------------------------------------------------------------------------------------------------------- | ----------- | -------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Vi điều khiển chính         | **ESP32-S3-DevKitC-1 N16R8** (16 MB flash, 8 MB PSRAM)                                                        | 3           | 1              | 1 bo phát triển, 1 bo thí nghiệm, **1 bo riêng cho secure boot ở GĐ2** (đốt eFuse là vĩnh viễn). 16 MB flash đủ chứa 2 firmware + 2 mô hình. Có tập lệnh vector tăng tốc AI/DSP |
| Cảm biến rung                 | **ADXL345** (module, giao tiếp SPI)                                                                          | 2           | 1              | Tần số lấy mẫu tới 3200 Hz, FIFO 32 mẫu, ±16 g, rẻ, dễ mua                                                                                                                                         |
| Cảm biến rung (nâng cấp)    | ICM-42688-P                                                                                                         | 1           | 2 (tùy chọn) | Nhiễu thấp hơn, lấy mẫu tới 32 kHz; để so sánh chất lượng cảm biến                                                                                                                            |
| Nguồn rung (bàn thí nghiệm) | Quạt PC 12 V 120 mm + khối nặng nhỏ dán lệch tâm                                                             | 2           | 1              | Rẻ, an toàn, tạo được các trạng thái: bình thường / mất cân bằng / lỏng chân đế                                                                                                          |
| Điều tốc quạt               | MOSFET logic-level hoặc dùng chân PWM của quạt 4 dây                                                          | 1           | 1              | Tạo nhiều tốc độ, làm dữ liệu đa dạng                                                                                                                                                             |
| Đo dòng/năng lượng         | **INA219** (hoặc INA226)                                                                                     | 1           | 2              | Đo năng lượng tiêu thụ khi cập nhật: Wi-Fi vs BLE, cả firmware vs chỉ mô hình                                                                                                                   |
| Vi điều khiển phụ           | **STM32 NUCLEO-L476RG** (hoặc bo STM32 có sẵn, flash ≥ 512 KB, có trong danh sách hỗ trợ của Zephyr) | 1           | 2              | Nút thứ hai chạy Zephyr + MCUboot; đồng thời đọc INA219 để đo năng lượng độc lập                                                                                                           |
| Máy chủ                       | **Raspberry Pi 5 4 GB + SSD 256 GB** (đã có, chạy pi-server)                                              | 1           | 1              | Phát bản cập nhật, thu telemetry, dashboard                                                                                                                                                             |
| Phụ kiện                      | Adapter 12 V, mạch hạ áp 5 V, breadboard, dây, ốc, keo nhiệt                                                  | —          | 1              |                                                                                                                                                                                                             |

> Giá tự khảo trên Shopee/Hshop/Thegioiic. Nên mua dư 1 ESP32-S3 vì bo thứ ba sẽ bị khóa vĩnh viễn ở GĐ2.

### 3.2 Nối dây chính (ESP32-S3 ↔ ADXL345, SPI)

| ADXL345  | ESP32-S3 | Ghi chú                                                      |
| -------- | -------- | ------------------------------------------------------------- |
| VCC      | 3V3      |                                                               |
| GND      | GND      |                                                               |
| SCL/SCLK | GPIO12   | SPI2 (FSPI)                                                   |
| SDA/SDI  | GPIO11   | MOSI                                                          |
| SDO      | GPIO13   | MISO                                                          |
| CS       | GPIO10   |                                                               |
| INT1     | GPIO9    | Báo FIFO đầy (watermark) → ngắt, không phải hỏi vòng |

Gắn ADXL345 **cứng** vào vỏ quạt (ốc hoặc keo epoxy), vì gắn lỏng thì dữ liệu sai. Ghi lại vị trí và hướng trục gắn
để các lần thu dữ liệu giống nhau.

### 3.3 Phân vùng flash ESP32-S3 (16 MB)

| Tên     | Loại         | Kích thước             | Mục đích                                                                                     |
| -------- | ------------- | ------------------------- | ----------------------------------------------------------------------------------------------- |
| nvs      | data/nvs      | 24 KB                     | Cấu hình, con trỏ mô hình đang dùng, số thứ tự phiên bản                            |
| otadata  | data/ota      | 8 KB                      | Firmware nào đang chạy                                                                       |
| phy_init | data/phy      | 4 KB                      |                                                                                                 |
| ota_0    | app/ota_0     | 3 MB                      | Firmware vùng A                                                                                |
| ota_1    | app/ota_1     | 3 MB                      | Firmware vùng B                                                                                |
| model_a  | data/0x40     | 1 MB                      | Mô hình vùng A (căn 64 KB để chạy trực tiếp từ flash qua mmap, không chép vào RAM) |
| model_b  | data/0x41     | 1 MB                      | Mô hình vùng B                                                                               |
| coredump | data/coredump | 64 KB                     | Lưu crash để phân tích                                                                     |
| storage  | data/littlefs | phần còn lại (~7.8 MB) | Ghi dữ liệu thô khi thu dataset, log cục bộ                                                |

---

## 4. Phần mềm và repo nền

| Lớp                    | Công nghệ                                                                                | Repo nền                                                                                                      |
| ----------------------- | ------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------- |
| Firmware ESP32-S3       | ESP-IDF v5.x (khóa một phiên bản cho cả nhóm), FreeRTOS                              | [espressif/esp-idf](https://github.com/espressif/esp-idf)                                                       |
| Xử lý tín hiệu      | FFT tối ưu cho ESP32-S3                                                                  | [espressif/esp-dsp](https://github.com/espressif/esp-dsp)                                                       |
| Chạy mô hình         | TensorFlow Lite Micro (bản Espressif, tăng tốc bằng ESP-NN); GĐ2 so sánh với ESP-DL | [esp-tflite-micro](https://github.com/espressif/esp-tflite-micro), [esp-dl](https://github.com/espressif/esp-dl) |
| BLE                     | NimBLE (có sẵn trong ESP-IDF); GĐ2: component `ble_ota`                               | [esp-iot-solution](https://github.com/espressif/esp-iot-solution)                                               |
| Mã hóa                | mbedTLS: ECDSA P-256 + SHA-256 (có sẵn trong ESP-IDF)                                    |                                                                                                                |
| Cập nhật delta (GĐ2) | `esp_delta_ota`                                                                          | [idf-extra-components](https://github.com/espressif/idf-extra-components)                                       |
| Nút STM32 (GĐ2)       | Zephyr RTOS + MCUboot + giao thức SMP                                                     | [zephyr](https://github.com/zephyrproject-rtos/zephyr), [mcuboot](https://github.com/mcu-tools/mcuboot)          |
| Huấn luyện            | Python, TensorFlow/Keras, NumPy; lượng tử hóa int8                                     |                                                                                                                |
| Máy chủ               | pi-server: Caddy + FastAPI + SQLite, Cloudflare Tunnel, Tailscale                          | [pi-server](https://github.com/TrongNguyen0/pi-server)                                                          |
| Công cụ trên PC      | Python: ký và đóng gói, client BLE (`bleak`), script đo đạc                      |                                                                                                                |

---

## 5. Thiết kế chi tiết

### 5.1 Chuỗi xử lý TinyML

```
ADXL345 3200 Hz, 3 trục ─▶ cửa sổ 1024 mẫu (~0.32 s), chồng 50%
   ─▶ bỏ thành phần DC, cửa sổ Hann ─▶ FFT 1024 điểm (esp-dsp)
   ─▶ đặc trưng: năng lượng 32 dải tần (log) × 3 trục + RMS, kurtosis, đỉnh
   ─▶ autoencoder int8 (chỉ học dữ liệu BÌNH THƯỜNG)
   ─▶ sai số tái tạo > ngưỡng  ⇒  BẤT THƯỜNG
```

- **Vì sao autoencoder:** chỉ cần dữ liệu "bình thường" để huấn luyện, phát hiện được cả lỗi chưa từng thấy. Thực tế
  ngoài nhà máy cũng hiếm có dữ liệu lỗi.
- **Trích đặc trưng phải giống hệt nhau trên PC và chip.** Viết `features.py` (Python) và `features.c` (firmware)
  theo cùng đặc tả, có **test so khớp**: cùng một file dữ liệu thô thì hai bên ra cùng vector đặc trưng (sai số < 1e-3).
- **Chia dữ liệu theo phiên thu**, không chia ngẫu nhiên từng cửa sổ. Chia ngẫu nhiên làm điểm số đẹp giả do các cửa
  sổ chồng nhau bị lọt từ tập huấn luyện sang tập kiểm tra.
- **Dataset tự thu:** mỗi trạng thái (bình thường / mất cân bằng / lỏng chân đế) × 3 tốc độ × nhiều phiên ngắn, ghi
  kèm nhãn và điều kiện thu.

### 5.2 Gói cập nhật và manifest

Mỗi bản cập nhật gồm 3 file, Pi chỉ lưu và phát lại:

```
manifest.json     # mô tả bản cập nhật
manifest.sig      # chữ ký ECDSA P-256 trên đúng các byte của manifest.json
<sha256>.bin      # firmware, hoặc gói mô hình (mô hình .tflite + golden samples)
```

```json
{
  "type": "model",
  "device_class": "vibe-s3",
  "seq": 7,
  "version": "ae-v3",
  "size": 48212,
  "sha256": "9f2c…",
  "min_fw_seq": 5,
  "feature_ver": 2,
  "selftest": { "samples": 8, "max_err": 0.02 }
}
```

| Trường                                                          | Chống lại                                                                        |
| ----------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| chữ ký trên manifest                                           | firmware/mô hình giả, máy chủ bị chiếm quyền                               |
| `sha256`                                                        | file bị sửa/hỏng khi truyền                                                    |
| `seq` tăng dần, chỉ nhận `seq` lớn hơn bản đang chạy | hạ cấp về bản cũ có lỗ hổng, phát lại manifest cũ                       |
| `device_class`, `min_fw_seq`, `feature_ver`                 | cài mô hình không khớp firmware hoặc khác cách trích đặc trưng         |
| `selftest`                                                      | mô hình "đúng chữ ký nhưng hỏng" (huấn luyện lỗi, lượng tử hóa sai) |

**Nguyên tắc:** kiểm chữ ký **trước** khi phân tích JSON, để thiết bị không xử lý dữ liệu chưa được xác thực.

### 5.3 Quy trình cập nhật mô hình trên thiết bị

```
1. GET /fota/manifest?type=model      → manifest.json + manifest.sig
2. kiểm chữ ký (khóa công khai nhúng trong firmware) ── sai → bỏ, báo cáo
3. kiểm seq / device_class / min_fw_seq / feature_ver ── không hợp lệ → bỏ
4. tải <sha256>.bin, ghi dần vào vùng mô hình KHÔNG dùng, vừa ghi vừa tính SHA-256
5. so SHA-256 ── sai → xóa vùng, bỏ
6. nạp mô hình mới từ vùng đó, chạy trên golden samples ── sai lệch > max_err → bỏ
7. ghi con trỏ "mô hình đang dùng" + seq vào NVS (bước chuyển đổi duy nhất)
8. báo cáo kết quả về Pi
```

Mất điện ở bất kỳ bước nào trước bước 7 thì thiết bị vẫn dùng mô hình cũ. Bước 7 được thiết kế nguyên tử, có kiểm chứng
bằng thí nghiệm rút điện.

### 5.4 Cập nhật firmware

- Dùng `esp_https_ota` với 2 vùng `ota_0`/`ota_1` và **app rollback** của ESP-IDF
  (`CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE`).
- Firmware mới khởi động ở trạng thái "chờ xác nhận". Nó tự kiểm tra: cảm biến đọc được, mô hình nạp được, kết nối
  được Pi. Đạt thì tự đánh dấu hợp lệ; không đạt hoặc treo thì khởi động lại vào bản cũ.
- **GĐ1:** kiểm chữ ký bằng phần mềm (`CONFIG_SECURE_SIGNED_APPS_NO_SECURE_BOOT`). Không đốt eFuse nên **làm lại được**.
- **GĐ2:** Secure Boot v2 + Flash Encryption bằng phần cứng, chống hạ cấp bằng eFuse. Chỉ làm trên **bo riêng**.

> ⚠️ **Secure Boot v2 và Flash Encryption đốt eFuse, KHÔNG THỂ HOÀN TÁC.** Cấu hình sai là mất bo vĩnh viễn. Chỉ làm
> ở GĐ2, đọc kỹ tài liệu ESP-IDF, thử ở chế độ Development trước, và giữ khóa ký an toàn (mất khóa thì không bao giờ
> cập nhật được bo đó nữa).

### 5.5 Máy chủ Pi (dự án `fota` trong pi-server)

| Đường dẫn                                       | Ai gọi                             | Chức năng                                                                    |
| --------------------------------------------------- | ----------------------------------- | ------------------------------------------------------------------------------ |
| `GET /fota/manifest?type=model\|firmware&class=…` | thiết bị                          | manifest + chữ ký mới nhất                                                 |
| `GET /fota/artifacts/<sha256>.bin`                | thiết bị                          | file tĩnh, Caddy phát trực tiếp                                            |
| `POST /fota/telemetry`                            | thiết bị                          | điểm bất thường, phiên bản, RSSI, uptime                                |
| `POST /fota/events`                               | thiết bị                          | kết quả cập nhật (thành công / lỗi gì / đã rollback)                 |
| dashboard                                           | nhóm, **chỉ qua Tailscale** | thiết bị, phiên bản, biểu đồ điểm bất thường, lịch sử cập nhật |

- **Không có API upload công khai.** Bản cập nhật được đưa lên bằng `scp` qua Tailscale. Người ngoài không có đường
  nào để đẩy file lên Pi.
- **Xác thực thiết bị:** GĐ1 dùng token riêng mỗi thiết bị (header). GĐ2 dùng khóa riêng mỗi thiết bị, giữ trong khối
  **Digital Signature** phần cứng của ESP32-S3; thiết bị ký telemetry nên token có bị lộ cũng không giả mạo được.
- **Cần URL cố định:** quick tunnel đổi URL mỗi lần khởi động lại.
  - Tốt nhất: mua tên miền và dùng named tunnel.
  - Tạm thời: cấu hình URL cho thiết bị qua BLE.
- **Sửa pi-server:** `bodylog` bỏ qua phản hồi nhị phân (file firmware), tránh ghi rác vào log.

### 5.6 Mô hình đe dọa

| Kẻ tấn công / sự cố                     | GĐ1 xử lý                                                   | GĐ2 bổ sung                                                                                     |
| -------------------------------------------- | -------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| Nghe lén / sửa gói trên đường truyền | HTTPS + chữ ký + SHA-256                                     |                                                                                                   |
| Máy chủ Pi bị chiếm quyền               | Khóa ký không nằm trên Pi → không ký được bản giả | Cập nhật theo từng đợt nhỏ (canary), nên bản lỗi chỉ ảnh hưởng một nhóm thiết bị |
| Phát lại bản cũ có lỗ hổng            | `seq` tăng dần lưu trong NVS                              | Bộ đếm phiên bản trong eFuse, xóa flash cũng không lùi được                           |
| Thiết bị giả gửi dữ liệu               | Token riêng mỗi thiết bị                                   | Khóa phần cứng (Digital Signature), telemetry có chữ ký                                     |
| Có thiết bị trong tay, đọc flash        | Không chống (nằm ngoài phạm vi GĐ1)                      | Flash Encryption + Secure Boot v2                                                                 |
| Mất điện khi cập nhật                   | Vùng A/B + chuyển đổi nguyên tử + rollback               | Đo trên số lần thử lớn hơn, cả với cập nhật delta                                      |
| Mô hình đúng chữ ký nhưng hỏng       | Golden self-test                                               | Theo dõi drift sau khi cập nhật                                                                |

---

## 6. Hai giai đoạn

### Giai đoạn 1: Đồ án 2 (8 tuần, 2 người)

**Điểm dừng:** *Một thiết bị ESP32-S3 phát hiện được bất thường rung động bằng TinyML, gửi kết quả về Pi; cập nhật được
firmware và mô hình từ Pi qua Wi-Fi, có kiểm chữ ký, chống hạ cấp, tự kiểm tra và rollback; có số liệu đo.*

| Làm                                                                    | Chưa làm (để GĐ2)                                     |
| ----------------------------------------------------------------------- | ---------------------------------------------------------- |
| Bàn thí nghiệm + dataset v1                                          | Secure Boot v2, Flash Encryption (eFuse)                   |
| Trích đặc trưng + autoencoder int8 chạy trên chip                 | BLE OTA                                                    |
| Cập nhật firmware qua Wi-Fi + rollback + kiểm chữ ký phần mềm    | Nút STM32                                                 |
| Cập nhật mô hình qua Wi-Fi: manifest ký số, A/B, golden self-test | Cập nhật delta, mã hóa gói cập nhật                 |
| BLE: xem trạng thái, cấu hình Wi-Fi/URL                             | Khóa thiết bị bằng phần cứng, telemetry có chữ ký |
| Dự án `fota` trên pi-server + dashboard cơ bản                   | Quản lý nhiều thiết bị, cập nhật theo đợt         |
| Đo đạc (mục 7)                                                      | Đo năng lượng bằng INA219                             |

**Phân công:**

- **SV A — Firmware & TinyML:** driver ADXL345, trích đặc trưng (C và Python), thu dataset, huấn luyện và lượng tử hóa,
  nhúng mô hình, BLE trạng thái/cấu hình.
- **SV B — Cập nhật an toàn & máy chủ:** phân vùng flash, OTA firmware + rollback, định dạng gói, công cụ ký, OTA mô
  hình + self-test, dự án `fota` trên Pi, dashboard, thí nghiệm rút điện.
- **Cả hai:** đo đạc, báo cáo, demo. Mỗi tuần review code chéo một lần.

**Kế hoạch:**

| Tuần         | SV A                                                                                                | SV B                                                                                  | Mốc kiểm tra                                                                  |
| ------------- | --------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| 1             | Lắp bàn thí nghiệm; ESP-IDF chạy được; thử TFLite Micro mẫu trên S3                      | Bảng phân vùng 16 MB; dựng `projects/fota` trên Pi                             | Cả hai build và nạp được firmware khung                                   |
| 2             | Driver ADXL345 SPI + FIFO + ngắt, 3200 Hz ổn định; truyền dữ liệu thô về PC                | API manifest/artifacts/telemetry; công cụ ký + đóng gói (`tools/sign.py`)     | Đồ thị rung động thô trên PC                                             |
| 3             | Thu dataset v1; `features.py` + `features.c` + test so khớp                                    | OTA firmware qua HTTPS từ Pi + app rollback                                          | Cập nhật firmware từ Pi, rút điện vẫn sống                              |
| 4             | Huấn luyện autoencoder, lượng tử hóa int8, chạy trên chip; gửi điểm bất thường về Pi | Kiểm chữ ký firmware; vùng model_a/model_b; nạp mô hình từ phân vùng (mmap) | Thiết bị báo bất thường khi dán khối nặng lệch tâm                   |
| 5 (giữa kỳ) | Golden samples xuất kèm mô hình; chọn ngưỡng                                                 | OTA mô hình: manifest ký số → tải → SHA-256 → self-test → chuyển đổi      | **Demo giữa kỳ: đổi mô hình từ xa, mô hình hỏng bị từ chối** |
| 6             | BLE: trạng thái + cấu hình Wi-Fi/URL                                                            | Dashboard; script thí nghiệm rút điện tự động                                 | Toàn hệ thống chạy end-to-end                                               |
| 7             | Đo độ chính xác, độ trễ, RAM/flash                                                          | Đo thời gian cập nhật; thử rút điện, gói giả, hạ cấp                      | Bảng số liệu đầy đủ                                                      |
| 8             | Báo cáo, slide, video demo                                                                        | Báo cáo, slide, video demo                                                          | **Nộp**                                                                  |

### Giai đoạn 2: Đồ án tốt nghiệp (hoàn thiện, có độ khó)

| Mảng                                 | Nội dung                                                                                                                                                    | Vì sao khó                                                                   |
| ------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------ |
| **Root of trust phần cứng**   | Secure Boot v2 + Flash Encryption (Release mode), chống hạ cấp bằng eFuse, quy trình nạp khóa cho thiết bị mới                                     | Thao tác không hoàn tác, phải thiết kế quy trình đúng ngay từ đầu |
| **Định danh thiết bị**      | Khóa riêng trong khối Digital Signature của ESP32-S3, telemetry có chữ ký, thu hồi thiết bị                                                        | Làm việc trực tiếp với khối bảo mật phần cứng                        |
| **BLE OTA**                     | Cập nhật firmware/mô hình qua BLE từ PC/điện thoại; tối ưu MTU, connection interval, có thể dùng L2CAP CoC                                      | So sánh định lượng BLE vs Wi-Fi về thời gian và năng lượng          |
| **Cập nhật delta**            | Chỉ gửi phần thay đổi cho firmware và mô hình                                                                                                        | Giữ được an toàn khi mất điện lúc đang vá                           |
| **Chuẩn hóa manifest**        | Chuyển sang dạng gần IETF SUIT (CBOR + COSE)                                                                                                              | Bám chuẩn quốc tế, so sánh với các bài báo                            |
| **Nhiều loại thiết bị**     | Nút STM32 (Zephyr + MCUboot) cập nhật qua ESP32-S3 bằng SMP over UART                                                                                    | Hai RTOS, hai bootloader, một hệ thống quản lý                            |
| **Quản lý nhiều thiết bị** | Nhóm thiết bị, cập nhật theo đợt (canary), tự dừng đợt khi tỉ lệ lỗi cao                                                                       | Thiết kế hệ thống phía máy chủ                                          |
| **TinyML nâng cao**            | Phân loại loại lỗi (1D-CNN), so sánh TFLite Micro vs ESP-DL, hiệu chỉnh ngưỡng trên thiết bị, phát hiện drift → kích hoạt huấn luyện lại | Vòng đời mô hình khép kín (MLOps ở biên)                              |
| **Đo năng lượng**           | INA219 do STM32 đọc độc lập                                                                                                                             | Phương pháp đo chuẩn, lặp lại được                                   |
| **Đánh giá bảo mật**       | Kịch bản tấn công có hệ thống: sửa gói, hạ cấp, phát lại, MITM, giả lập Pi bị chiếm quyền                                                  | Viết như một bài báo                                                      |
| **CI**                          | GitHub Actions build firmware, chạy test trên PC; khóa ký **không** đưa lên CI                                                                 | Quy trình phát triển chuyên nghiệp                                        |

Mục tiêu GĐ2: đủ chất lượng để viết **bài báo hội nghị** từ kết quả đo đạc.

---

## 7. Chỉ tiêu và cách đo (Giai đoạn 1)

| Chỉ tiêu                 | Cách đo                                                                     | Mục tiêu dự kiến                                                |
| -------------------------- | ----------------------------------------------------------------------------- | ------------------------------------------------------------------- |
| Phát hiện bất thường  | F1 / ROC-AUC trên các phiên kiểm tra (chia theo phiên)                   | F1 ≥ 0.90                                                          |
| Độ trễ suy luận        | Bộ đếm thời gian chu kỳ (cycle counter) quanh hàm suy luận, 1000 lần  | < 20 ms / cửa sổ                                                  |
| Tài nguyên               | Kích thước mô hình, tensor arena, heap còn trống                       | Mô hình < 100 KB, arena < 64 KB                                   |
| Lấy mẫu                  | Số mẫu mất / giây ở 3200 Hz                                              | 0 mẫu mất                                                         |
| Thời gian cập nhật      | Từ lúc nhận manifest tới lúc dùng bản mới: firmware vs chỉ mô hình | Báo cáo tỉ lệ (kỳ vọng chỉ mô hình nhanh hơn nhiều lần) |
| Chịu mất điện          | Rút điện ngẫu nhiên khi cập nhật (rơ-le hoặc thủ công), N = 30     | 30/30 khởi động lại vào bản hợp lệ                          |
| Chặn gói không hợp lệ | Gói sửa 1 byte, sai chữ ký, `seq` cũ, mô hình hỏng                  | 100% bị từ chối, có ghi lỗi về Pi                             |
| Telemetry                  | Tỉ lệ gói tới Pi, độ trễ đầu-cuối                                   | ≥ 99%                                                              |

Các con số trên là mục tiêu, không phải cam kết. Báo cáo ghi đúng số đo được, kể cả khi không đạt.

---

## 8. Cấu trúc repo (dự kiến)

```
secure-tinyml-ota/
├── README.md                   # file này
├── docs/                       # kiến trúc, định dạng gói, mô hình đe dọa, nhật ký thí nghiệm
├── firmware/
│   ├── esp32s3/                # dự án ESP-IDF
│   │   ├── partitions.csv
│   │   ├── main/
│   │   └── components/         # adxl345, features, inference, model_store, fw_update, ble_svc, telemetry
│   └── stm32/                  # GĐ2: ứng dụng Zephyr + MCUboot
├── ml/                         # thu dữ liệu, features.py, train.py, export.py (tflite int8 + golden samples)
├── server/fota/                # dự án cho pi-server: copy/clone vào /srv/pi-server/projects/fota
├── tools/                      # sign.py, package.py, ble_client.py, bench/ (script đo đạc)
└── .github/workflows/          # GĐ2: CI
```

**Khóa ký riêng (private key) không bao giờ nằm trong repo.** Repo chỉ chứa khóa công khai.

---

## 9. Rủi ro và cách xử lý

| Rủi ro                                       | Xử lý                                                                                                |
| --------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| Đốt nhầm eFuse, mất bo                    | GĐ1 không đụng eFuse; GĐ2 dùng bo riêng, thử chế độ Development trước                     |
| Mất khóa ký                                | Sao lưu khóa offline ở 2 nơi; GĐ1 dùng khóa thử, GĐ2 tạo khóa thật                         |
| Đặc trưng trên chip lệch với Python     | Test so khớp `features.c` vs `features.py` ngay từ tuần 3                                       |
| Mô hình tốt khi thử nhưng kém thực tế | Chia dữ liệu theo phiên, thu ở nhiều tốc độ và nhiều ngày                                   |
| ADXL345 nhiễu hoặc lấy mẫu không đều   | Dùng ngắt FIFO watermark, kiểm tra số mẫu mất; GĐ2 so sánh với ICM-42688-P                    |
| URL quick tunnel đổi liên tục             | Mua tên miền; tạm thời cấu hình URL qua BLE                                                      |
| Trễ tiến độ                               | Mốc giữa kỳ tuần 5 là phần lõi; tuần 8 có dư thời gian; mục "chưa làm" chuyển sang GĐ2 |

---

## 10. Tài liệu tham khảo chính

Thông tin bài báo đã đối chiếu qua Crossref. **Xếp hạng Q cần tra lại trên [scimagojr.com](https://www.scimagojr.com) trước
khi ghi vào báo cáo.**

**Cập nhật firmware an toàn**

1. S. El Jaouhari, E. Bouvet, "Secure firmware Over-The-Air updates for IoT: Survey, challenges, and discussions,"
   *Internet of Things*, vol. 18, 100508, 2022. [doi:10.1016/j.iot.2022.100508](https://doi.org/10.1016/j.iot.2022.100508)
2. K. Zandberg, K. Schleiser, F. Acosta, H. Tschofenig, E. Baccelli, "Secure Firmware Updates for Constrained IoT
   Devices Using Open Standards: A Reality Check," *IEEE Access*, vol. 7, pp. 71907–71920, 2019.
   [doi:10.1109/ACCESS.2019.2919760](https://doi.org/10.1109/ACCESS.2019.2919760)
3. M. J. B. de Sousa et al., "Over-the-air firmware update for IoT devices on the wild," *Internet of Things*,
   vol. 19, 100578, 2022. [doi:10.1016/j.iot.2022.100578](https://doi.org/10.1016/j.iot.2022.100578)
4. A. De Simone, G. Turvani, F. Riente, "Incremental firmware update over-the-air for low-power IoT devices over
   LoRaWAN," *Internet of Things*, vol. 34, 101772, 2025. [doi:10.1016/j.iot.2025.101772](https://doi.org/10.1016/j.iot.2025.101772)
5. C.-Y. Park, S.-J. Lee, I.-G. Lee, "Secure and Lightweight Firmware Over-the-Air Update Mechanism for Internet of
   Things," *Electronics*, vol. 14, 1583, 2025. [doi:10.3390/electronics14081583](https://doi.org/10.3390/electronics14081583)
6. K. Sahlmann, V. Clemens, M. Nowak, B. Schnor, "MUP: Simplifying Secure Over-The-Air Update with MQTT for Constrained
   IoT Devices," *Sensors*, vol. 21, 10, 2021. [doi:10.3390/s21010010](https://doi.org/10.3390/s21010010)

**TinyML và cập nhật mô hình**

7. S. S. Saha, S. S. Sandha, M. Srivastava, "Machine Learning for Microcontroller-Class Hardware: A Review,"
   *IEEE Sensors Journal*, vol. 22, pp. 21362–21390, 2022. [doi:10.1109/JSEN.2022.3210773](https://doi.org/10.1109/JSEN.2022.3210773)
8. Z. Huang, K. Zandberg, K. Schleiser, E. Baccelli, "RIOT-ML: toolkit for over-the-air secure updates and performance
   evaluation of TinyML models," *Annals of Telecommunications*, vol. 80, pp. 283–297, 2024.
   [doi:10.1007/s12243-024-01041-5](https://doi.org/10.1007/s12243-024-01041-5)
9. B. Sudharsan et al., "OTA-TinyML: Over the Air Deployment of TinyML Models and Execution on IoT Devices,"
   *IEEE Internet Computing*, vol. 26, pp. 69–78, 2022. [doi:10.1109/MIC.2021.3133552](https://doi.org/10.1109/MIC.2021.3133552)

**Tài liệu kỹ thuật:** ESP-IDF Programming Guide (OTA, App Rollback, Secure Boot v2, Flash Encryption, Digital
Signature), ESP32-S3 Technical Reference Manual, ADXL345 Datasheet (Analog Devices), MCUboot documentation,
IETF RFC 9019 (SUIT architecture).

---

## 11. Việc cần chốt trước khi bắt đầu tuần 1

- [ ] Mua phần cứng theo mục 3.1 (đặc biệt 3 × ESP32-S3 N16R8, 2 × ADXL345, quạt 12 V)
- [ ] Chốt phiên bản ESP-IDF dùng chung cho cả nhóm
- [ ] Quyết định mua tên miền (để có URL cố định cho thiết bị)
- [ ] Tạo repo GitHub, mời thành viên còn lại
- [ ] Gửi giảng viên hướng dẫn duyệt phạm vi Giai đoạn 1

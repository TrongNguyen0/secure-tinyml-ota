# Secure TinyML OTA — Giai đoạn 1 (Đồ án 2)

**Giám sát rung động bằng TinyML trên ESP32-S3, cập nhật an toàn firmware và mô hình AI từ xa qua máy chủ Raspberry Pi 5.**

| Tài liệu | Nội dung |
|---|---|
| **README.md** (file này) | Hệ thống chạy như thế nào, chức năng, cách dùng từng bước, kết quả kiểm thử |
| [../CHANGELOG.md](../CHANGELOG.md) | Lịch sử thay đổi, quyết định, các lỗi đã phát hiện và sửa |
| [../docs/DESIGN.md](../docs/DESIGN.md) | Bản thiết kế gốc: bài toán, phần cứng, 2 giai đoạn, chỉ tiêu |
| [../giai-doan-2](../giai-doan-2/README.md) | Giai đoạn 2 (Đồ án tốt nghiệp): mở rộng từ đúng mã nguồn này |

**Trạng thái:** toàn bộ phần mềm Giai đoạn 1 đã viết xong và **đã kiểm thử trên PC**: test C, test suy luận TFLite
Micro, test Python, build firmware thật, test đầu-cuối với máy chủ thật. **Chưa chạy trên phần cứng thật**; các bước
ở mục 6 là để làm điều đó.

---

## 1. Tóm tắt trong 30 giây

```
          (PC của nhóm, giữ KHÓA KÝ)                       (Raspberry Pi 5, pi-server)
 dữ liệu ─▶ huấn luyện ─▶ gói mô hình ─▶ KÝ SỐ ─▶ scp ─▶  Caddy phát file tĩnh  ◀── thiết bị tải về
                         firmware .bin ─┘                  fota: telemetry, sự kiện, dashboard ◀── thiết bị gửi lên
                                                                     ▲
                                                 HTTPS (Cloudflare Tunnel) qua Wi-Fi
                                                                     │
 ADXL345 ─SPI─▶ ESP32-S3: FFT ─▶ 105 đặc trưng ─▶ autoencoder int8 ─▶ điểm bất thường ─▶ telemetry
                          │
                          ├─ OTA mô hình: kiểm chữ ký ─▶ ghi vùng dự phòng ─▶ SHA-256 ─▶ tự kiểm tra ─▶ chuyển nguyên tử
                          ├─ OTA firmware: kiểm chữ ký ─▶ ota_0/ota_1 ─▶ khởi động lại ─▶ tự kiểm tra ─▶ giữ hoặc quay về
                          └─ BLE: xem trạng thái, cấu hình Wi-Fi/URL/token (chỉ vài phút đầu sau khi bật)
```

**Ba ý chính:**
1. Thiết bị tự phát hiện rung động bất thường bằng AI chạy ngay trên chip, không cần mạng để suy luận.
2. Firmware và mô hình đều được **ký số trên máy của nhóm**. Máy chủ chỉ chuyển file; kể cả khi máy chủ bị chiếm
   quyền, kẻ tấn công cũng không cài được bản giả.
3. Cập nhật **chịu được mất điện ở bất kỳ thời điểm nào**, có tự kiểm tra và tự quay về bản cũ.

---

## 2. Hệ thống chạy như thế nào

### 2.1 Đo và phát hiện bất thường (liên tục, trên thiết bị)

| Bước | Ở đâu | Chi tiết |
|---|---|---|
| 1. Lấy mẫu | `components/adxl345` | ADXL345 3200 Hz, ±16 g, SPI 5 MHz. FIFO 32 mẫu, ngắt khi đủ 16 mẫu (watermark), đọc theo lô. Tràn FIFO được đếm là mẫu bị mất |
| 2. Cửa sổ trượt | `main/sensor.c` | Mỗi trục giữ 1024 mẫu gần nhất (0.32 s). Cứ 512 mẫu mới (chồng 50 %) thì xử lý một cửa sổ, tức ~6 lần/giây |
| 3. Đặc trưng | `components/core/vibe_features.c` | Mỗi trục: bỏ DC, cửa sổ Hann, FFT 1024 điểm, năng lượng 32 dải tần (log), RMS, kurtosis, đỉnh → **105 số** |
| 4. Mô hình | `components/infer` | Chuẩn hóa (trung bình/độ lệch đi kèm gói mô hình) → lượng tử int8 → autoencoder (105→48→12→48→105) trên TFLite Micro → điểm = sai số tái tạo (MSE) |
| 5. Quyết định | `main/sensor.c` | Điểm > ngưỡng (đi kèm gói mô hình) ⇒ bất thường |
| 6. Báo cáo | `main/telemetry.c` | Mỗi 10 s gửi lên Pi: số cửa sổ, số bất thường, điểm trung bình/lớn nhất, ngưỡng, phiên bản, RSSI, heap, mẫu bị mất, thời gian xử lý mỗi cửa sổ |

Vì sao **autoencoder**: chỉ cần học dữ liệu *bình thường*, nên phát hiện được cả kiểu lỗi chưa từng gặp. Ngoài thực tế,
dữ liệu lỗi rất hiếm.

### 2.2 Cập nhật mô hình (từ PC đến thiết bị)

```
PC:  ml/train.py ─▶ ml/out/model.pkg ─▶ tools/release.py model ... --seq N ─▶ tools/publish.py pi@<tailscale-ip>
Pi:  projects/fota/artifacts/vibe-s3/model.txt (manifest) + model.sig (chữ ký) + blobs/<sha256>.bin
ESP32-S3 (mỗi 5 phút, hoặc ngay khi nhận lệnh BLE "check"):
  1. tải model.txt + model.sig
  2. kiểm chữ ký ECDSA P-256 bằng khóa công khai nhúng trong firmware ── sai ⇒ "rejected bad_signature"
  3. đọc manifest; kiểm: đúng loại thiết bị, seq > seq đã cài, firmware đủ mới, cùng phiên bản đặc trưng, vừa vùng nhớ
  4. tải blobs/<sha256>.bin (địa chỉ suy ra từ hash đã ký, không lấy từ máy chủ), ghi dần vào vùng KHÔNG dùng
     (model_a/model_b), vừa ghi vừa tính SHA-256 ── sai ⇒ "rejected hash_mismatch"
  5. ánh xạ vùng vừa ghi (mmap), kiểm tra cấu trúc gói ── sai ⇒ "rejected bad_package"
  6. chạy mô hình mới trên 8 mẫu golden đi kèm; so với điểm số PC đã tính ── lệch > max_err ⇒ "rejected selftest"
  7. ghi trạng thái mới vào NVS bằng MỘT lần ghi nguyên tử ⇒ chuyển sang mô hình mới ngay, không cần khởi động lại
  8. gửi sự kiện "model_update ok" kèm thời gian cập nhật và sai số self-test
```

Mất điện trước bước 7: thiết bị vẫn chạy mô hình cũ. Mất điện sau bước 7: thiết bị chạy mô hình mới. Không có trạng
thái nào ở giữa. Test `test_core` kiểm chứng điều này bằng cách cắt điện ở **cả 32 thao tác** của một lần cập nhật.

### 2.3 Cập nhật firmware

```
PC:  sửa firmware/esp32s3/version.txt (= seq mới) ─▶ idf.py build ─▶ tools/release.py firmware build/....bin --seq N
     (release.py đọc version nhúng trong file .bin và từ chối nếu không khớp --seq)
ESP32-S3:
  1-3. giống mô hình (chữ ký, seq > firmware đang chạy, vừa vùng 3 MB)
  4.   tải vào vùng ota_0/ota_1 KHÔNG chạy, vừa ghi vừa tính SHA-256; ESP-IDF kiểm tra cấu trúc ảnh
  5.   lưu "đang chờ báo cáo" vào NVS, đặt vùng mới làm vùng khởi động, khởi động lại
  6.   firmware mới chạy ở trạng thái CHỜ XÁC NHẬN; tự kiểm tra trong 120 s: cảm biến đọc được + kết nối được máy chủ
       - đạt ⇒ đánh dấu hợp lệ
       - không đạt ⇒ tự quay về bản cũ
       - treo / crash / mất điện trước khi đánh dấu ⇒ bootloader tự quay về bản cũ ở lần khởi động sau
  7.   báo "fw_update ok" (kèm thời gian tải) hoặc "rolled_back"
```

### 2.4 Cấu hình qua BLE

Thiết bị phát BLE tên `vibe-XXXX`. Dùng `tools/provision.py` để đặt Wi-Fi, URL máy chủ, id và token thiết bị, chế độ
chạy, hoặc ra lệnh `check` / `reboot`.
- Ghi cấu hình **chỉ được chấp nhận trong 5 phút đầu sau khi bật nguồn**: phải có mặt và cắm lại nguồn mới đổi được.
- Ghi yêu cầu **kết nối đã mã hóa** (LE Secure Connections).
- Đọc trạng thái thì lúc nào cũng được.

### 2.5 Thu dữ liệu thật

Đặt `mode=collect` qua BLE ⇒ thiết bị gửi dữ liệu thô qua cổng USB-UART 921600 baud, theo khung có số thứ tự và
checksum. `ml/collect.py` ghi thành `ml/data/<trạng thái>-s<tốc độ>-<thời gian>.npy` và báo số khung bị mất.

---

## 3. Chức năng và nơi kiểm thử

| Chức năng | Code | Kiểm thử |
|---|---|---|
| Driver ADXL345 3200 Hz, FIFO, ngắt, đếm mẫu mất | `components/adxl345` | build; cần phần cứng |
| Trích 105 đặc trưng, bản C khớp bản Python | `core/vibe_features.c`, `ml/features.py` | `test_core`: 14 cửa sổ × 105 đặc trưng, sai số ≤ 3×10⁻⁶ |
| Suy luận int8 TFLite Micro + golden self-test | `components/infer` | `test_infer`: cùng mã TFLM với firmware, điểm số khớp Python ≤ 7×10⁻⁴ |
| Manifest ký số ECDSA P-256, bộ phân tích chặt | `core/manifest.c` | `test_core`: 22 trường hợp (hợp lệ, sửa, sai khóa, sai định dạng) |
| Luật cài đặt (loại, seq, firmware, đặc trưng, kích thước) | `core/manifest.c` | `test_core`: 9 trường hợp |
| Gói mô hình có kiểm tra biên | `core/package.c`, `ml/package.py` | `test_core`: 12 gói hỏng; `pytest` |
| Kho A/B chịu mất điện, tự lùi khi hỏng | `core/store.c`, `main/model.c` | `test_core`: cắt điện ở 32 điểm; lật bit vùng đang chạy |
| OTA mô hình | `main/updater.c`, `main/model.c` | `run_e2e`: 8 kịch bản qua máy chủ thật |
| OTA firmware + rollback bootloader | `main/updater.c` | `run_e2e` (ảnh firmware thật); rollback cần phần cứng |
| Telemetry, sự kiện, thời gian xử lý | `main/telemetry.c` | `run_e2e`, `pytest` máy chủ |
| BLE trạng thái/cấu hình, cửa sổ 5 phút | `main/ble.c`, `main/config.c` | build; cần phần cứng |
| Chế độ thu dữ liệu, giao thức khung | `main/sensor.c`, `ml/collect.py` | `pytest`: khung bị cắt, nhiễu, sai checksum |
| Dữ liệu giả lập, huấn luyện, lượng tử hóa | `ml/synth.py`, `ml/train.py` | `pytest`; kiểm trên dữ liệu seed mới |
| Khóa ký, phát hành, đẩy lên Pi | `tools/keygen.py`, `release.py`, `publish.py` | `pytest`; `run_e2e` |
| Máy chủ: token thiết bị, telemetry, dashboard | `server/fota` | `pytest` (5 test) + `run_e2e` qua Caddy thật |
| Thiết bị giả lập (demo không cần phần cứng) | `tools/device_sim.py` | dùng trong `run_e2e` |

---

## 4. Cấu trúc repo

```
giai-doan-1/
├── README.md                    (CHANGELOG.md, docs/DESIGN.md ở thư mục cha)
├── requirements.txt             thư viện Python phía PC (đã khóa phiên bản)
├── scripts/test_all.sh          chạy toàn bộ kiểm thử
├── firmware/esp32s3/            dự án ESP-IDF 5.5
│   ├── version.txt              số thứ tự firmware (seq) = chống hạ cấp
│   ├── partitions.csv           ota_0, ota_1 (3 MB), model_a, model_b (1 MB), nvs, coredump
│   ├── sdkconfig.defaults       rollback, PSRAM, NimBLE, console 921600
│   ├── main/                    ứng dụng: config, net, sensor, model, updater, telemetry, ble, Kconfig
│   │   └── update_pub.pem       khóa công khai để kiểm chữ ký (tạo bằng tools/keygen.py)
│   ├── components/core/         logic thuần C, chạy cả trên PC: vibe_features, manifest, package, store
│   ├── components/infer/        TFLite Micro (esp-tflite-micro 1.4.1)
│   ├── components/adxl345/      driver cảm biến
│   └── test/host/               test C trên PC (Docker): test_core.c, test_infer.cc
├── ml/                          features.py, synth.py, collect.py, train.py, package.py
├── tools/                       keygen.py, release.py, publish.py, provision.py, device_sim.py
├── server/fota/                 dự án pi-server: Caddyfile, compose.yml, app/ (FastAPI), tests/
├── tests/fixtures/              sinh dữ liệu kiểm thử cho test C từ chính các công cụ Python
├── tests/python/                test Python cho ml/ và tools/
├── tests/e2e/                   test đầu-cuối: Caddy + fota + thiết bị giả lập
└── keys/                        KHÓA RIÊNG (không bao giờ commit, đã có trong .gitignore)
```

---

## 5. Chạy thử trên PC (chưa cần phần cứng)

Cần: Python 3.12, Docker Desktop, Git Bash (Windows) hoặc bash.

```bash
python -m venv .venv
.venv/Scripts/pip install -r requirements.txt     # Linux/macOS: .venv/bin/pip
bash scripts/test_all.sh                          # ~1.5 phút khi đã có cache; lần đầu lâu hơn (tải image)
bash scripts/test_all.sh --quick                  # bỏ build firmware và test đầu-cuối
```

`test_all.sh` lần lượt:
1. sinh dữ liệu giả lập và huấn luyện (nếu chưa có),
2. sinh fixture,
3. chạy `pytest`,
4. chạy test C có AddressSanitizer và test TFLite Micro,
5. build firmware bằng ESP-IDF 5.5.6 trong Docker,
6. dựng Caddy của pi-server + máy chủ fota trong Docker (chỉ mở `127.0.0.1:18080`) rồi chạy thiết bị giả lập qua 8
   kịch bản tấn công/cập nhật.

Demo thiết bị giả lập với máy chủ thật (sau khi triển khai mục 6.4):

```bash
.venv/Scripts/python tools/device_sim.py --base https://<url>/fota --id sim01 --token <token> --fw-seq 1
```

---

## 6. Chạy với phần cứng thật

### 6.1 Lắp mạch

Theo [docs/DESIGN.md mục 3](../docs/DESIGN.md): ESP32-S3-DevKitC-1 N16R8, ADXL345 nối SPI.

| ADXL345 | ESP32-S3 |
|---|---|
| VCC / GND | 3V3 / GND |
| SCL (SCLK) | GPIO12 |
| SDA (SDI, MOSI) | GPIO11 |
| SDO (MISO) | GPIO13 |
| CS | GPIO10 |
| INT1 | GPIO9 |

Đổi chân trong `idf.py menuconfig` → *Secure TinyML OTA → ADXL345 pins*. Gắn cảm biến **cứng** vào vỏ quạt.

### 6.2 Khóa ký (làm MỘT lần cho cả nhóm)

```bash
.venv/Scripts/python tools/keygen.py
```
- `keys/update_priv.pem`: **sao lưu offline ở 2 nơi** (USB cất riêng + trình quản lý mật khẩu). Mất khóa thì không bao
  giờ cập nhật được các thiết bị đã nạp firmware nữa. Chỉ máy phát hành mới cần có nó.
- `firmware/esp32s3/main/update_pub.pem`: commit vào repo để cả nhóm build ra cùng một firmware.
- Repo hiện có sẵn một cặp khóa tạo lúc phát triển, khóa riêng nằm trong `keys/` trên máy đã tạo nó. Muốn dùng khóa
  mới: `tools/keygen.py --force`, rồi build và nạp lại firmware bằng dây.

### 6.3 Build và nạp firmware

```bash
# build (Docker, không cần cài ESP-IDF):
docker run --rm -v "$PWD:/project" -w /project/firmware/esp32s3 espressif/idf:v5.5.6 idf.py build
# hoặc cài ESP-IDF v5.5.x rồi: cd firmware/esp32s3 && idf.py build

# nạp từ Windows (Docker không thấy cổng COM). Cắm vào cổng "UART" của DevKitC, xem số COM trong Device Manager:
cd firmware/esp32s3/build
../../../.venv/Scripts/python -m esptool --chip esp32s3 -p COM5 -b 921600 write-flash "@flash_args"
# xem log:
../../../.venv/Scripts/python -m serial.tools.miniterm COM5 921600
```

Có thể đặt sẵn Wi-Fi/URL/id khi build (`idf.py menuconfig` → *Secure TinyML OTA*), nhưng **không đặt token** vào
cấu hình build: token nên được nạp qua BLE (mục 6.5).

### 6.4 Máy chủ trên Pi (dựa trên pi-server)

```bash
# trên PC: chép dự án lên Pi qua Tailscale
scp -r server/fota pi@<tailscale-ip>:/srv/pi-server/projects/
# trên Pi:
cd /srv/pi-server
mkdir -p projects/fota/data
echo "FOTA_ADMIN_PASSWORD=$(openssl rand -base64 18)" > projects/fota/.env && chmod 600 projects/fota/.env
cat projects/fota/.env                     # ghi lại mật khẩu dashboard
./pi up fota
docker compose -f projects/fota/compose.yml exec fota python -m app.admin add dev01   # in ra token (chỉ 1 lần)
./pi url                                   # URL công khai, ví dụ https://abc.trycloudflare.com
```

- **URL máy chủ của thiết bị** = `<URL công khai>/fota`.
- Dashboard: `<URL công khai>/fota/` (user `admin`, mật khẩu ở `.env`).
- Log realtime: Dozzle `http://<tailscale-ip>:8081`, container `fota-fota-1` và `core-caddy-1`.

> Quick tunnel đổi URL mỗi lần Pi khởi động lại; khi đó phải nạp lại URL qua BLE. Mua tên miền + named tunnel
> (README của pi-server) để có URL cố định.

### 6.5 Cấu hình thiết bị qua BLE

Bật nguồn thiết bị (cửa sổ cấu hình 5 phút bắt đầu), rồi:

```bash
.venv/Scripts/python tools/provision.py scan
.venv/Scripts/python tools/provision.py set vibe-1a2b ssid=<wifi> pass=<mật-khẩu> \
    url=https://abc.trycloudflare.com/fota id=dev01 token=<token-ở-bước-6.4>
.venv/Scripts/python tools/provision.py status vibe-1a2b
```

Thiết bị tự khởi động lại, kết nối Wi-Fi và bắt đầu gửi telemetry (lúc này chưa có mô hình).

### 6.6 Thu dữ liệu, huấn luyện, phát hành mô hình

```bash
.venv/Scripts/python tools/provision.py set vibe-1a2b mode=collect
.venv/Scripts/python ml/collect.py --port COM5 --state normal    --speed 0 --seconds 60
.venv/Scripts/python ml/collect.py --port COM5 --state normal    --speed 1 --seconds 60
.venv/Scripts/python ml/collect.py --port COM5 --state imbalance --speed 1 --seconds 60 --note "khối 2 g ở đầu cánh"
.venv/Scripts/python ml/collect.py --port COM5 --state loose     --speed 1 --seconds 60 --note "nới 2 ốc chân đế"
#   ... cần ≥ 30 phiên "normal" ở nhiều ngày và nhiều tốc độ (xem CHANGELOG, lỗi số 7)
.venv/Scripts/python tools/provision.py set vibe-1a2b mode=run

rm -rf ml/data/syn-*                        # bỏ dữ liệu giả lập khi đã có dữ liệu thật
.venv/Scripts/python ml/train.py            # -> ml/out/model.pkg, metrics.json (F1, ROC-AUC, theo từng trạng thái)
.venv/Scripts/python tools/release.py model ml/out/model.pkg --seq 1 --version ae-real-1
.venv/Scripts/python tools/publish.py pi@<tailscale-ip>
.venv/Scripts/python tools/provision.py cmd vibe-1a2b check   # hoặc chờ tối đa 5 phút
```

Mỗi mô hình mới phải có **`--seq` lớn hơn** mô hình đang chạy.

### 6.7 Phát hành firmware mới

```bash
echo 2 > firmware/esp32s3/version.txt       # seq mới
docker run --rm -v "$PWD:/project" -w /project/firmware/esp32s3 espressif/idf:v5.5.6 idf.py build
.venv/Scripts/python tools/release.py firmware firmware/esp32s3/build/secure_tinyml_ota.bin --seq 2 --version 0.2.0
.venv/Scripts/python tools/publish.py pi@<tailscale-ip>
```

---

## 7. Định dạng và giao thức (tham chiếu)

### 7.1 Manifest (`<class>/<type>.txt`) và chữ ký (`.sig`)

```
format=1
type=model                 # hoặc firmware
class=vibe-s3
seq=2                      # thiết bị chỉ nhận seq lớn hơn bản đã cài
version=ae-v2              # nhãn hiển thị, [A-Za-z0-9._-]{1,23}
size=21248
sha256=<64 hex>            # file tải về: artifacts/blobs/<sha256>.bin
min_fw_seq=1               # chỉ có ở model
feature_ver=1              # chỉ có ở model
max_err=0.02               # chỉ có ở model: dung sai self-test
```
- `.sig` = chữ ký ECDSA P-256 / SHA-256, dạng DER, trên **đúng từng byte** của `.txt`.
- Khóa không biết thì bỏ qua (để mở rộng sau); khóa trùng thì từ chối.
- Manifest phải nhỏ hơn 1024 byte.

### 7.2 Gói mô hình (`model.pkg`)

Header 24 byte `"TMPK"`, rồi các bảng float32: mean, std, golden_x, golden_score. Sau đó là file `.tflite`, căn lề
16 byte. Chi tiết ở `components/core/package.h`. Mọi thứ ảnh hưởng tới kết quả (chuẩn hóa, ngưỡng, mẫu kiểm tra) đều
nằm **trong cùng một gói đã ký** với mô hình.

### 7.3 API máy chủ (sau `<URL>/fota`)

| Phương thức | Đường dẫn | Xác thực | Mô tả |
|---|---|---|---|
| GET | `/artifacts/<class>/<type>.txt\|.sig` | không | Caddy phát tĩnh, `Cache-Control: no-store` |
| GET | `/artifacts/blobs/<sha256>.bin` | không | Caddy phát tĩnh (nội dung đã được bảo vệ bằng chữ ký) |
| POST | `/api/v1/telemetry` | `X-Device-Id` + `Authorization: Bearer <token>` | JSON telemetry, kiểm tra kiểu và miền giá trị |
| POST | `/api/v1/events` | như trên | `{kind, seq, result, reason, duration_ms}` |
| GET | `/` | HTTP Basic `admin` | dashboard, tự làm mới mỗi 15 s |
| GET | `/api/v1/devices` | HTTP Basic `admin` | danh sách thiết bị (JSON) |
| GET | `/healthz` | không | kiểm tra sống |

Quản lý thiết bị **không có API công khai**, chỉ qua SSH: `python -m app.admin add|list|revoke`. Token chỉ lưu dạng
SHA-256.

### 7.4 BLE

| Đặc tính | UUID | Quyền |
|---|---|---|
| Dịch vụ | `7b1e0001-5a1d-4f3c-9b8e-3c2a1f0e9d01` | |
| status | `7b1e0002-…` | đọc, notify: `fw=1 model=2/ae-v2 score=0.31 thr=1.05 wifi=1 rssi=-58 up=600s last=...` |
| config | `7b1e0003-…` | ghi (mã hóa): `ssid=` `pass=` `url=` `id=` `token=` `mode=run\|collect` `cmd=check\|reboot` |

### 7.5 Khung dữ liệu thô (chế độ collect)

`A5 5A | u32 seq | u16 n | n × (i16 x, y, z) | u16 tổng các byte dữ liệu`, little-endian, UART 921600 baud.

---

## 8. Bảo mật trong Giai đoạn 1

| Tình huống | Hệ thống xử lý | Đã kiểm chứng |
|---|---|---|
| Kẻ tấn công chiếm máy chủ, đẩy firmware/mô hình của họ | Chữ ký không hợp lệ ⇒ từ chối | `run_e2e` "foreign signature" |
| Sửa manifest sau khi ký | Chữ ký không khớp ⇒ từ chối | `test_core`, `run_e2e` |
| Tráo file trên máy chủ | SHA-256 không khớp ⇒ từ chối, vùng đang chạy không bị đụng | `test_core`, `run_e2e` |
| Phát lại bản cũ có lỗ hổng | `seq` phải tăng ⇒ bỏ qua | `test_core`, `run_e2e` |
| Mô hình ký đúng nhưng hỏng | Golden self-test ⇒ từ chối, giữ mô hình cũ | `test_infer`, `run_e2e` |
| Mất điện giữa chừng | A/B + một lần ghi nguyên tử; firmware: rollback bootloader | `test_core` (32 điểm cắt) |
| Thiết bị giả gửi dữ liệu | Token riêng từng thiết bị, lưu dạng hash, thu hồi được | `pytest` máy chủ |
| Người lạ đổi cấu hình qua BLE | Chỉ trong 5 phút sau khi bật + kết nối mã hóa | cần phần cứng |
| Dữ liệu xấu gửi lên máy chủ | Kiểm kiểu/miền, từ chối NaN, giới hạn 64 KB, escape HTML | `pytest` máy chủ |

**Chưa bảo vệ trong GĐ1** (để GĐ2): người có thiết bị trong tay đọc/ghi flash (cần Secure Boot v2 + Flash Encryption);
token lộ thì giả được telemetry (GĐ2: khóa trong khối Digital Signature); tấn công từ chối dịch vụ vào máy chủ.

---

## 9. Kết quả kiểm thử hiện tại (trên PC)

| Bộ test | Kết quả |
|---|---|
| `test_core` (C, ASan + UBSan) | **1662 kiểm tra, 0 lỗi**: đặc trưng khớp Python (≤ 2.7×10⁻⁶); 22 manifest; 9 luật; 12 gói hỏng; cắt điện ở 32 điểm luôn ra đúng v1 hoặc v2 |
| `test_infer` (TFLM thật, ASan) | **36 kiểm tra, 0 lỗi**: self-test sai số 1.3×10⁻⁴; toàn chuỗi trên chip khớp Python ≤ 7×10⁻⁴; arena **3 248 byte**; mô hình **19 784 byte** |
| `pytest` | **11 test** (ml, tools) + **5 test** máy chủ |
| Build firmware ESP-IDF 5.5.6 | thành công, **1.35 MB** (vùng 3 MB còn trống 57 %), RAM tĩnh 69.5 % |
| `run_e2e` | **22/22**: Caddy thật + fota + thiết bị giả lập; firmware thật được ký và "cài" |
| Mô hình trên dữ liệu giả lập | F1 = 1.0, ROC-AUC = 1.0 trên tập test. Trên 45 phiên **mới** (seed khác): báo nhầm 0 %, phát hiện 100 % cả hai loại lỗi |

> Dữ liệu giả lập dễ hơn dữ liệu thật nhiều. Số liệu đưa vào báo cáo phải lấy từ dữ liệu thu bằng ADXL345 (mục 6.6).

---

## 10. Đo đạc cho báo cáo (khi có phần cứng)

| Chỉ tiêu (DESIGN mục 7) | Cách lấy số |
|---|---|
| F1 / ROC-AUC | `ml/out/metrics.json` sau `train.py` trên dữ liệu thật (chia theo phiên) |
| Độ trễ xử lý mỗi cửa sổ | cột *proc/window* trên dashboard (trung bình 1 giờ), hoặc trường `proc_us` trong bảng `telemetry` |
| Tài nguyên | log khởi động: `arena N bytes`; `idf.py size`; trường `heap` |
| Lấy mẫu không mất | cột *dropped* (FIFO tràn + hàng đợi đầy) |
| Thời gian cập nhật mô hình và firmware | cột *ms* trong bảng sự kiện (`duration_ms`) |
| Chịu mất điện (N = 30) | publish bản mới, rút nguồn ngẫu nhiên khi log hiện `installing`/`downloading`, cắm lại; đếm lần thiết bị chạy đúng bản cũ hoặc mới (sự kiện + log) |
| Chặn gói không hợp lệ | làm lại các kịch bản trong `tests/e2e/run_e2e.py` với thiết bị thật; xem sự kiện `rejected` |
| Telemetry đầy đủ | đếm số bản ghi trong `telemetry` so với thời gian chạy / 10 s |

Truy vấn nhanh trên Pi: `sqlite3 /srv/pi-server/projects/fota/data/fota.db "select kind,result,reason,duration_ms from events"`.

---

## 11. Giới hạn đã biết

- Chưa chạy trên phần cứng thật: driver ADXL345, BLE, Wi-Fi, rollback của bootloader và tốc độ thật cần kiểm chứng ở
  tuần 1–3.
- Self-test dùng kernel tham chiếu trên PC. Trên chip, ESP-NN có thể làm tròn khác một chút; dung sai `max_err = 0.02`
  dư nhiều so với mức sai lệch đo được (10⁻⁴), nhưng phải xác nhận trên chip.
- Trong lúc ghi flash (cập nhật), cache bị tắt nên ADXL345 có thể tràn FIFO vài lần, hiện ở cột *dropped*.
- Giữa hai lần đổi tên file lúc publish, thiết bị có thể đọc được cặp manifest/chữ ký lệch nhau. Khi đó nó báo
  `bad_signature` một lần rồi tự thử lại ở lần kiểm tra sau.
- Kích thước tối đa: firmware 3 MB, gói mô hình 1 MB.

---

## 12. Xử lý sự cố

| Hiện tượng | Nguyên nhân thường gặp |
|---|---|
| Build báo `update_pub.pem is missing` | chưa chạy `tools/keygen.py` |
| Log `device id 0x.., expected 0xE5` | sai dây SPI, thiếu GND, sai chân CS |
| `no Wi-Fi configured` | chưa provision qua BLE |
| `provision.py`: *device refused* | quá 5 phút từ lúc bật: rút nguồn, cắm lại rồi làm ngay |
| Sự kiện `rejected bad_signature` liên tục | firmware trên chip được build với khóa công khai khác khóa đang dùng để ký |
| `rejected not_newer` không thấy (không có gì xảy ra) | `--seq` không lớn hơn bản đang chạy |
| `rejected needs_newer_firmware` | mô hình phát hành với `--min-fw-seq` cao hơn firmware hiện tại |
| `fw_update rolled_back` | firmware mới không đọc được cảm biến hoặc không tới được máy chủ trong 120 s |
| Telemetry 401 | sai `id`/`token`, hoặc thiết bị đã bị `revoke` |
| `collect.py` báo frames lost | cáp USB kém, sai baud (phải 921600) |

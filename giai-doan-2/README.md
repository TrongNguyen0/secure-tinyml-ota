# Secure TinyML OTA — Giai đoạn 2 (Đồ án tốt nghiệp)

**Giám sát rung động bằng TinyML trên ESP32-S3, cập nhật an toàn firmware, mô hình AI và nút STM32 từ xa; root of
trust phần cứng; cập nhật theo đợt cho nhiều thiết bị.**

| Tài liệu | Nội dung |
|---|---|
| **README.md** (file này) | Hệ thống chạy như thế nào, chức năng, cách dùng từng bước, giao thức, kết quả |
| [docs/SECURITY-EVAL.md](docs/SECURITY-EVAL.md) | Đánh giá bảo mật: 18 kiểu tấn công, cơ chế chặn, bài kiểm thử chứng minh |
| [../CHANGELOG.md](../CHANGELOG.md) | Lịch sử thay đổi, quyết định, lỗi đã phát hiện và sửa |
| [../docs/DESIGN.md](../docs/DESIGN.md) | Bản thiết kế gốc (2 giai đoạn) |
| [../giai-doan-1](../giai-doan-1/README.md) | Giai đoạn 1: nền tảng mà giai đoạn này mở rộng |

**Trạng thái:** toàn bộ phần mềm đã viết và **đã kiểm thử trên PC**:
- firmware ESP32-S3: cấu hình thường và cấu hình bảo mật, đều build và ký thật;
- nút STM32: Zephyr + MCUboot, build thật;
- test C (ASan/UBSan + fuzz), test suy luận TFLite Micro, test Python;
- test đầu-cuối với máy chủ thật và đội thiết bị giả lập.

**Chưa chạy trên phần cứng thật.** Phần đốt eFuse cố ý không tự động hóa (mục 7.9).

---

## 1. Giai đoạn 2 thêm gì so với Giai đoạn 1

| Mảng | Giai đoạn 1 | Giai đoạn 2 |
|---|---|---|
| Manifest | `key=value` + file `.sig` riêng | **CBOR + COSE_Sign1 (ES256)** theo kiểu IETF SUIT, gói gọn trong **1 file** đổi tên nguyên tử |
| Định danh thiết bị | token bearer | **khóa ECDSA P-256 sinh ngay trên chip**, mọi request được ký, bộ đếm chống phát lại |
| Cập nhật | tải toàn bộ | **delta (detools)**: patch còn **1.6–1.8 %** kích thước; hash của patch và của ảnh kết quả đều được kiểm |
| Kênh truyền | Wi-Fi | Wi-Fi **và BLE OTA**, cùng một đường kiểm chữ ký và cài đặt |
| Nhiều thiết bị | mọi máy nhận cùng một bản | **rollout canary**: theo % hoặc nhóm, **tự dừng** khi tỉ lệ lỗi vượt ngưỡng, rồi promote |
| AI | autoencoder phát hiện bất thường | **+ phân loại kiểu lỗi** (phân tầng), **hiệu chỉnh ngưỡng tại chỗ**, **phát hiện drift** |
| Thiết bị khác loại | — | **nút STM32 (Zephyr + MCUboot)**, ESP32-S3 làm gateway qua **SMP over UART** |
| Root of trust | kiểm chữ ký bằng phần mềm | **Secure Boot v2 + Flash Encryption + chống hạ cấp bằng eFuse + NVS mã hóa** (cấu hình riêng) |
| Đo đạc | thời gian xử lý | **+ năng lượng mỗi lần cập nhật** (INA219 trên STM32, chân đánh dấu từ ESP32) |
| Kiểm thử | test C, e2e | **+ fuzz 220 000 đầu vào**, đối chiếu chéo C ↔ Python (chữ ký, SMP), e2e có rollout, **CI** |

---

## 2. Kiến trúc

```
        PC của nhóm (OFFLINE, giữ 3 khóa: update_priv, secure_boot_signing_key, mcuboot_ec256)
  dữ liệu ─▶ train.py ─▶ model.pkg ─┐
  idf.py build ─▶ firmware.bin ─────┼─▶ release.py: COSE_Sign1(manifest CBOR) [+ patch delta] ─▶ publish.py (scp)
  west build ─▶ zephyr.signed.bin ──┘                                     (stable hoặc --candidate)
                                                    │
                    Raspberry Pi 5 — pi-server, projects/fota
                    ├─ Caddy: /fota/artifacts/** (tĩnh: blobs, .cose)
                    └─ fota app: GET /api/v1/update/<type>  (request KÝ) → chọn manifest theo rollout
                                 POST telemetry / events (request KÝ) · dashboard · rollout tự dừng
                                                    │ HTTPS qua Cloudflare Tunnel
     ┌──────────────────────────────────────────────┴───────────────────────────────┐
     │ ESP32-S3: ADXL345 → FFT → 105 đặc trưng → autoencoder int8 → bất thường?        │
     │          → bộ phân loại int8 → loại lỗi (imbalance / loose / unknown)           │
     │          hiệu chỉnh ngưỡng · drift (Page-Hinkley) · khóa thiết bị (NVS)         │
     │          install.c: firmware/mô hình, full hoặc delta, từ Wi-Fi hoặc BLE        │
     │          node.c: gateway SMP ───────── UART1 ──────────┐                        │
     │          GPIO đánh dấu "đang cập nhật" ──────────────┐ │                        │
     └──────────────────────────────────────────────────────┼─┼────────────────────────┘
                                                            ▼ ▼
                         STM32 NUCLEO-L476RG: MCUboot + Zephyr (SMP server, tự xác nhận ảnh)
                         INA219 nối tiếp nguồn ESP32 → CSV ~500 Hz → tools/energy.py
```

---

## 3. Hệ thống chạy như thế nào

### 3.1 Phát hiện, phân loại, tự thích nghi (trên ESP32-S3)

1. Lấy mẫu, cửa sổ và trích đặc trưng giống GĐ1 (ADXL345 3200 Hz, cửa sổ 1024 mẫu chồng 50%, 105 đặc trưng).
2. **Autoencoder int8** cho điểm bất thường. Điểm vượt ngưỡng thì cửa sổ là bất thường.
3. Chỉ những cửa sổ bất thường mới qua **bộ phân loại int8** để gán kiểu lỗi. Nếu độ tin cậy < 0.6, cửa sổ được gán
   **`unknown`**, tức là một kiểu lỗi mô hình chưa từng học.
   - Lý do phân tầng: thử cho bộ phân loại học cả lớp "normal" thì nó nhầm 238/496 cửa sổ "loose" thành "normal",
     trong khi autoencoder bắt được 100% (CHANGELOG, lỗi số 10).
4. **Hiệu chỉnh ngưỡng tại chỗ** (`cmd=calibrate` qua BLE, khi máy đang chạy khỏe):
   - Thu 300 cửa sổ (~50 s), đặt ngưỡng = phân vị 99.5% × 1.5, đúng công thức của `train.py`.
   - Ngưỡng mới lưu trong NVS, gắn với seq của mô hình: đổi mô hình thì quay về ngưỡng của gói.
5. **Drift**: kiểm định Page-Hinkley trên log(điểm) của các cửa sổ bình thường. Khi mức nền tăng dần (mòn, lỏng ốc
   từ từ, đổi điểm vận hành), thiết bị gửi **một** sự kiện `drift` và dashboard hiện cảnh báo.
   - Kiểm thử: drift tăng 30% được phát hiện sau **22 cửa sổ (~4 s)**, không báo nhầm lần nào trong 10 000 cửa sổ ổn định.

### 3.2 Định danh thiết bị và request có chữ ký

- **Khóa:** lần khởi động đầu, chip sinh khóa ECDSA P-256 bằng RNG phần cứng và lưu trong NVS. Với cấu hình bảo mật,
  NVS được mã hóa bằng khóa HMAC trong eFuse, nên khóa không rời khỏi chip.
- **Đăng ký:** đọc khóa công khai qua BLE (`provision.py identity`), rồi `app.admin enroll` trên Pi. Dấu vân tay
  (8 byte đầu của SHA-256) hiện ở cả log thiết bị lẫn dashboard để đối chiếu.
- **Mỗi request** có 3 header:
  - `X-Device-Id`
  - `X-Counter`: tăng nghiêm ngặt. Giá trị được *đặt trước* 256 số một lần vào NVS để khỏi ghi flash mỗi request,
    và không lặp lại sau khi khởi động lại.
  - `X-Signature`: chữ ký trên chuỗi `METHOD \n path \n counter \n sha256(body)`.
- **Máy chủ** kiểm chữ ký rồi tăng `last_counter` bằng **một câu lệnh nguyên tử**, nên request bị phát lại luôn bị từ chối.

### 3.3 Cập nhật (Wi-Fi)

```
1. GET /api/v1/update/model   (request ký) → máy chủ chọn: candidate của rollout đang chạy (nếu thiết bị được chọn)
                                             hoặc stable (bản mới nhất giữa file stable và rollout đã promote)
2. kiểm COSE_Sign1 (ES256, khóa nhúng trong firmware) TRƯỚC khi đọc nội dung manifest
3. luật: đúng class, seq > bản đã cài, firmware đủ mới, cùng phiên bản đặc trưng, vừa vùng nhớ,
         secure_version ≥ bộ đếm eFuse (firmware)
4. nếu manifest có delta VÀ bản đang chạy đúng là bản gốc (so SHA-256) → tải patch, ngược lại tải bản đầy đủ
   (địa chỉ tải = artifacts/blobs/<sha256 trong manifest>.bin, không bao giờ do máy chủ chỉ định)
5. install.c: byte đến → hash(patch) → detools → hash(ảnh) → ghi vùng KHÔNG chạy
   - mô hình: vùng model_a/b (gom khối 16 byte cho flash encryption) → self-test 2 mô hình → commit NVS nguyên tử
   - firmware: ota_0/1 (xóa dần trong lúc ghi) → esp_ota_end (với secure boot: kiểm chữ ký RSA) → khởi động lại
                → tự kiểm tra trong 120 s → giữ, hoặc bootloader tự quay về bản cũ
6. sự kiện về máy chủ: ok / rejected / failed / rolled_back, lý do, thời gian, full hay delta
```

### 3.4 Cập nhật qua BLE

`tools/ble_update.py` gửi **đúng file `.cose` và blob** đã phát hành, qua dịch vụ GATT OTA.
- Gói `B` (bắt đầu), rồi các gói dữ liệu `[offset][bytes]`, rồi gói `E` (kết thúc).
- Thiết bị kiểm chữ ký manifest **ngay khi nhận đủ manifest**, trước byte payload đầu tiên. Sau đó dùng
  **cùng `install.c`** như đường Wi-Fi.
- Mất gói hoặc lặp gói (offset không liên tục) thì hủy ngay.
- Sau khi cài xong firmware, thiết bị khởi động lại và báo kết quả lên máy chủ khi có mạng.

### 3.5 Nút STM32 (ESP32-S3 làm gateway)

1. Lấy manifest loại `node` (class `stm32-l476`), kiểm chữ ký và luật cài đặt.
2. Đọc phiên bản đang chạy của STM32 qua SMP (`image state`).
3. Tải ảnh MCUboot đã ký vào PSRAM, kiểm SHA-256.
4. **SMP upload** từng khối 256 byte qua UART1 (tiếp tục theo `off` mà STM32 trả về).
5. Kiểm ảnh đã vào slot 1 với đúng số phiên bản. Nếu không vào được (sai chữ ký imgtool) thì `rejected not_in_slot1`.
6. `image test` + `reset`. MCUboot đổi slot, ứng dụng mới **tự kiểm tra (đọc được INA219) rồi mới tự xác nhận**.
7. Đọc lại: chạy bản mới và đã xác nhận thì `ok`; MCUboot đã quay về bản cũ thì `rolled_back`.

Hai lớp chữ ký: manifest COSE (ESP32 kiểm) và chữ ký imgtool (MCUboot kiểm).

### 3.6 Rollout canary

```
release.py model ml/out/model.pkg --seq 7 --candidate          → vibe-s3/candidates/model-7.cose
fota rollout start model vibe-s3/candidates/model-7.cose --percent 10 --halt-at 0.2 --min 3
```
- **Chọn thiết bị:** hash(id rollout, id thiết bị) mod 100 < phần trăm. Kết quả xác định: cùng thiết bị luôn được hoặc
  không được chọn, và **mở rộng phần trăm thì giữ nguyên các thiết bị đã chọn**. Có thể giới hạn theo nhóm
  (`--group lab`).
- **Tự dừng:** mỗi sự kiện cập nhật của seq đó được tính. Khi ≥ `min` thiết bị đã thử và tỉ lệ thất bại
  (rejected/failed/rolled_back) ≥ `halt-at`, đợt bị **dừng** và mọi thiết bị quay về kênh stable.
- **Promote:** chỉ đổi trạng thái trong DB. App chỉ có quyền **đọc** `artifacts/`, nên không thể sửa thứ thiết bị
  tải về.
- E2E đã kiểm: bản canary hỏng đến được 2/8 thiết bị thì tự dừng, cả đội vẫn ở bản cũ. Bản tốt cho nhóm `lab`, sau
  đó promote thì mọi thiết bị nhận.

### 3.7 Root of trust phần cứng (cấu hình `sdkconfig.secure`)

| Thành phần | Tác dụng |
|---|---|
| Secure Boot v2 (RSA-3072) | Bootloader chỉ chạy ảnh ký bằng `keys/secure_boot_signing_key.pem`; `esp_ota_end` kiểm cả ảnh OTA |
| Flash Encryption (XTS-AES) | Firmware, **mô hình** (vùng `encrypted`) và NVS không đọc được bằng dây |
| NVS encryption (HMAC eFuse) | Khóa thiết bị và cấu hình được mã hóa bằng khóa chỉ chip đó có |
| Anti-rollback (`secure_version`, eFuse 16 nấc) | Bootloader từ chối ảnh cũ dù ký đúng; manifest mang `secure_version`, thiết bị kiểm trước khi tải |
| Bảng phân vùng riêng | Bootloader bảo mật 44 KB không vừa dưới 0x8000 → bảng ở 0x10000 (`partitions_secure.csv`) |

### 3.8 Đo năng lượng

Ghép mạch như sau:
- INA219 mắc nối tiếp nguồn 5 V của ESP32-S3.
- Chân `CONFIG_APP_PIN_ENERGY_MARKER` của ESP32 nối vào PA0 của STM32.
- ESP32 giữ chân này **mức cao từ `install_begin` tới `install_finish`**.

STM32 gửi CSV `t_us,bus_mV,current_uA,marker` qua ST-Link. `tools/energy.py` tích phân V·I trên từng khoảng đánh dấu
và in thời gian, năng lượng (mJ), công suất trung bình, dòng đỉnh cho từng lần cập nhật. Dùng để so sánh full/delta và
Wi-Fi/BLE.

---

## 4. Chức năng và kiểm thử

| Chức năng | Code | Kiểm thử |
|---|---|---|
| CBOR đọc/ghi có kiểm biên | `core/cbor.c` | `test_core` cbor + fuzz |
| COSE_Sign1 ES256 | `core/cose.c`, `tools/cose.py` | `test_core`: 32 trường hợp; `pytest` |
| Manifest v2 + luật (`secure_version`) | `core/manifest.c`, `tools/release.py` | `test_core`, `pytest`, `run_e2e` |
| Gói mô hình v2 (2 mô hình, nhãn) | `core/package.c`, `ml/package.py` | `test_core`: 21 gói; `pytest` |
| Kho A/B + flush 16 byte, chịu mất điện | `core/store.c`, `main/model.c` | `test_core`: cắt điện ở mọi thao tác |
| Delta detools | `core/delta.c`, `components/detools`, `tools/delta.py` | `test_core`: 2 cặp, patch hỏng, sai bản gốc; `run_e2e` |
| Đường cài đặt chung | `main/install.c` | build; logic qua `test_core` |
| BLE OTA | `core/blexfer.c`, `main/ble.c`, `tools/ble_update.py` | `test_core` blexfer; `pytest` plan |
| Khóa thiết bị + request ký + bộ đếm | `core/reqsig.c`, `main/identity.c`, `server/fota/app/reqsig.py` | `test_core` + đối chiếu Python; `pytest`; `run_e2e` |
| Gateway SMP cho STM32 | `core/smp.c`, `main/node.c` | `test_core` + đối chiếu thư viện `smp`; fuzz |
| Nút STM32 (MCUboot, tự xác nhận, đo năng lượng) | `firmware/stm32-node` | build Zephyr 4.4.2 sysbuild + `imgtool verify`; `run_e2e` kênh node |
| Autoencoder + bộ phân loại int8 | `components/infer`, `ml/train.py` | `test_infer`: khớp Python 14/14 cửa sổ |
| Hiệu chỉnh ngưỡng, drift | `core/adapt.c`, `main/model.c` | `test_core`: khớp numpy; drift sau 22 cửa sổ |
| Rollout canary, tự dừng, promote | `server/fota/app/main.py`, `admin.py` | `pytest` (20 thiết bị), `run_e2e` (10 thiết bị) |
| Cấu hình bảo mật | `sdkconfig.secure`, `partitions_secure.csv`, `scripts/build_secure.sh` | build + `espsecure verify_signature` |
| Đo năng lượng | `tools/energy.py`, `stm32-node/src/main.c` | `pytest` (tích phân) |
| CI | `../.github/workflows/ci.yml` | GitHub Actions |

---

## 5. Cấu trúc thư mục

```
giai-doan-2/
├── README.md · docs/SECURITY-EVAL.md · requirements.txt
├── scripts/test_all.sh            mọi kiểm thử (--quick, --node)
├── scripts/build_secure.sh        build cấu hình bảo mật + kiểm chữ ký
├── firmware/esp32s3/
│   ├── partitions.csv · partitions_secure.csv · sdkconfig.defaults · sdkconfig.secure · version.txt
│   ├── main/       config, net (request ký), identity, sensor, model, install, updater, node, telemetry, ble
│   ├── components/core/      cbor, cose, manifest, package, store, delta, reqsig, adapt, blexfer, smp, vibe_features
│   ├── components/infer/     TFLite Micro: 2 mô hình
│   ├── components/detools/   detools 0.53.0 + heatshrink (BSD-2 / ISC, nguyên bản)
│   ├── components/adxl345/
│   └── test/host/            test_core.c, test_infer.cc, run.sh, Dockerfile
├── firmware/stm32-node/          Zephyr app: src/main.c, prj.conf, sysbuild.conf (+ sysbuild/mcuboot.overlay), VERSION,
│                                 boards/ (UART, I2C, phân vùng flash), west.yml, build.sh
├── ml/                           features, synth, collect, package (v2), train (AE + bộ phân loại)
├── tools/                        keygen, release (COSE, delta, candidate, node), publish, cose, delta, provision,
│                                 ble_update, device_sim, energy
├── server/fota/                  app/main.py (API ký, rollout), app/admin.py, app/reqsig.py, Caddyfile, compose.yml
└── tests/                        fixtures (+ check_from_c.py), python, e2e
```

---

## 6. Chạy thử trên PC

```bash
# từ thư mục do-an-tinyml-ota/ (môi trường Python dùng chung cho 2 giai đoạn)
python -m venv .venv && .venv/Scripts/pip install -r giai-doan-2/requirements.txt
cd giai-doan-2
bash scripts/test_all.sh           # mô hình, fixture, pytest, firmware thường + bảo mật, test C, e2e
bash scripts/test_all.sh --quick   # bỏ build firmware và e2e
bash scripts/test_all.sh --node    # thêm build STM32 (lần đầu tải image Zephyr ~7.6 GB)
```

---

## 7. Chạy với phần cứng thật

### 7.1 Ba khóa (tạo một lần cho cả nhóm, giữ OFFLINE, sao lưu 2 nơi)

| File | Tạo bằng | Dùng để | Mất thì |
|---|---|---|---|
| `keys/update_priv.pem` | `tools/keygen.py` | ký manifest (firmware, mô hình, node) | không cập nhật được thiết bị nào nữa |
| `keys/secure_boot_signing_key.pem` | `scripts/build_secure.sh` (lần đầu) | ký ảnh cho Secure Boot | bo đã bật secure boot không chạy được ảnh mới |
| `keys/mcuboot_ec256.pem` | `firmware/stm32-node/build.sh` (lần đầu) | ký ảnh STM32 cho MCUboot | STM32 không nhận ảnh mới |

### 7.2 Firmware ESP32-S3 (cấu hình thường, dùng cho phát triển)

Giống GĐ1 mục 6.3: `idf.py build` trong Docker, rồi nạp bằng `esptool` từ Windows. Bật chân đánh dấu năng lượng và
nút STM32 trong `idf.py menuconfig` → *Secure TinyML OTA*.

### 7.3 Máy chủ (pi-server)

```bash
scp -r server/fota pi@<tailscale-ip>:/srv/pi-server/projects/
# trên Pi:
cd /srv/pi-server && mkdir -p projects/fota/data
echo "FOTA_ADMIN_PASSWORD=$(openssl rand -base64 18)" > projects/fota/.env && chmod 600 projects/fota/.env
./pi up fota
alias fota='docker compose -f projects/fota/compose.yml exec -T fota python -m app.admin'
```

### 7.4 Đăng ký thiết bị

```bash
# PC: bật nguồn thiết bị (cửa sổ cấu hình 5 phút), đọc khóa công khai
.venv/Scripts/python tools/provision.py identity vibe-1a2b > dev01.pem
scp dev01.pem pi@<tailscale-ip>:
# Pi: so dấu vân tay in ra với dòng "device key fingerprint" trong log thiết bị
fota enroll dev01 --group lab < ~/dev01.pem
# PC:
.venv/Scripts/python tools/provision.py set vibe-1a2b ssid=<wifi> pass=<mk> url=https://<url>/fota id=dev01
```

### 7.5 Mô hình: thu dữ liệu, huấn luyện, phát hành theo đợt

```bash
# thu dữ liệu như GĐ1 (mode=collect, ml/collect.py); cần ≥ 2 kiểu lỗi cho bộ phân loại
.venv/Scripts/python ml/train.py                                   # metrics.json: F1, AUC, ma trận nhầm lẫn
.venv/Scripts/python tools/release.py model ml/out/model.pkg --seq 7 --candidate --delta-from old/model.pkg
.venv/Scripts/python tools/publish.py pi@<tailscale-ip>
# Pi:
fota rollout start model vibe-s3/candidates/model-7.cose --percent 20 --halt-at 0.2 --min 3
fota rollout list            # theo dõi tried/failed; tự dừng nếu lỗi nhiều
fota rollout widen 1 100     # rồi:
fota rollout promote 1
```

### 7.6 Firmware mới, kèm delta

```bash
cp firmware/esp32s3/build/secure_tinyml_ota.bin old.bin        # bản đang chạy trên thiết bị
echo 2 > firmware/esp32s3/version.txt && <build>
.venv/Scripts/python tools/release.py firmware firmware/esp32s3/build/secure_tinyml_ota.bin --seq 2 --delta-from old.bin
```

### 7.7 BLE OTA

```bash
.venv/Scripts/python tools/ble_update.py vibe-1a2b dist/artifacts/vibe-s3/model.cose
.venv/Scripts/python tools/ble_update.py vibe-1a2b dist/artifacts/vibe-s3/firmware.cose --delta
```

### 7.8 Nút STM32 và đo năng lượng

```bash
# build (Docker; workspace Zephyr nằm trong volume sto-zephyr-ws, ngoài repo)
docker run --rm -v "$PWD:/src" -v sto-zephyr-ws:/ws zephyrprojectrtos/ci:v0.29.4 bash /src/firmware/stm32-node/build.sh
# nạp lần đầu (MCUboot + app) bằng STM32CubeProgrammer: firmware/stm32-node/build/merged.hex
# phát hành bản node mới: tăng VERSION_TWEAK trong firmware/stm32-node/VERSION, build lại, rồi
.venv/Scripts/python tools/release.py node firmware/stm32-node/build/stm32-node/zephyr/zephyr.signed.bin --seq 2
```

Nối dây:

| STM32 NUCLEO-L476RG | Nối với |
|---|---|
| PA9 (D8) TX / PA10 (D2) RX | ESP32-S3 GPIO18 RX / GPIO17 TX (UART1), chung GND |
| PB8 (D15) / PB9 (D14) | INA219 SCL / SDA, INA219 mắc nối tiếp nguồn ESP32 |
| PA0 (A0) | ESP32-S3 `CONFIG_APP_PIN_ENERGY_MARKER` |

```bash
.venv/Scripts/python tools/energy.py --port COM7 --seconds 600 --csv energy.csv
```

### 7.9 Cấu hình bảo mật trên bo riêng (KHÔNG HOÀN TÁC)

> ⚠️ Chỉ làm trên **bo ESP32-S3 thứ ba**. Sau lần khởi động đầu, eFuse bị đốt vĩnh viễn.

1. `bash scripts/build_secure.sh`: build `build-secure/` và kiểm chữ ký. Lần đầu sẽ tạo `keys/secure_boot_signing_key.pem`;
   sao lưu khóa này **trước khi nạp**.
2. Nạp **bootloader thủ công** theo lệnh ESP-IDF in ra (secure boot không tự nạp bootloader), rồi nạp bảng phân vùng
   (0x10000), `ota_data_initial.bin` và app.
3. Khởi động lần đầu, theo dõi log:
   - bootloader tạo khóa flash encryption, mã hóa flash tại chỗ, đốt digest secure boot;
   - app sinh khóa HMAC cho NVS (eFuse key 4) và khóa thiết bị.
4. Kiểm tra bằng `espefuse.py summary`. Thử nạp một ảnh **không ký** thì phải bị từ chối.
5. Chế độ `DEVELOPMENT` vẫn cho nạp lại qua UART (ảnh đã mã hóa). Chỉ chuyển sang `RELEASE` khi đã diễn tập đủ.
6. Tăng `CONFIG_BOOTLOADER_APP_SECURE_VERSION` **chỉ khi vá lỗi bảo mật** (eFuse chỉ có 16 nấc).

---

## 8. Định dạng và giao thức

### 8.1 Manifest (CBOR map, khóa số nguyên, trong COSE_Sign1 tag 18, protected `{1: -7}`)

| Khóa | Ý nghĩa | | Khóa | Ý nghĩa |
|---|---|---|---|---|
| 1 | format = 2 | | 8 | min_fw_seq (model) |
| 2 | type: 1 firmware, 2 model, 3 node | | 9 | feature_ver (model) |
| 3 | class | | 10 | max_err tính bằng ppm (model) |
| 4 | seq | | 11 | delta `{1 from_sha256, 2 from_size, 3 patch_size, 4 patch_sha256}` |
| 5 | version | | 12 | secure_version (firmware) |
| 6 | size · 7 sha256 của ảnh cuối | | khác | bỏ qua (đã được ký); trùng khóa thì từ chối |

### 8.2 Gói mô hình v2

Header 32 byte `"TMPK"` gồm: format 2, số đặc trưng, số mẫu golden, số lớp, ngưỡng, offset/len của autoencoder và
bộ phân loại. Sau đó là các bảng float32 (mean, std, golden_x, golden_score, golden_class), rồi nhãn (16 byte mỗi
nhãn), rồi 2 file `.tflite` căn lề 16 byte. Chi tiết ở `components/core/package.h`.

### 8.3 API máy chủ

| Phương thức | Đường dẫn | Xác thực | Mô tả |
|---|---|---|---|
| GET | `/api/v1/update/{firmware,model,node}` | request ký | `.cose` dành cho thiết bị này (200) hoặc 204 |
| POST | `/api/v1/telemetry` | request ký | + `calibrated`, `faults {label: count, unknown}` |
| POST | `/api/v1/events` | request ký | kind: `fw_update`, `model_update`, `node_update`, `boot`, `calibration`, `drift` |
| GET | `/artifacts/blobs/<sha256>.bin` | không | Caddy phát tĩnh |
| GET | `/`, `/api/v1/devices`, `/api/v1/rollouts` | HTTP Basic admin | dashboard, JSON |

Quản trị chỉ qua SSH: `app.admin enroll | list | revoke | rollout start|widen|promote|halt|list`.

### 8.4 BLE

| UUID `7b1e00NN-…` | Đặc tính | Quyền |
|---|---|---|
| 02 | status | đọc, notify (`id=<vân tay> fw=… model=…/… score= thr=…(cal) …`) |
| 03 | config: `ssid pass url id mode cmd=check\|reboot\|calibrate` | ghi, mã hóa, 5 phút đầu |
| 04 | identity: khóa công khai PEM | đọc |
| 11 / 12 / 13 | OTA ctrl / data / status | ghi mã hóa / ghi (có hoặc không phản hồi) / đọc-notify |

### 8.5 SMP (gateway ↔ STM32)

Header 8 byte (v1) + CBOR. Khung serial dùng base64, CRC-16/XMODEM, dòng ≤ 127 byte bắt đầu bằng `06 09` hoặc
`04 14` (giống `smp.packet` và Zephyr). Các lệnh dùng: image upload, image state đọc/test, os reset.

---

## 9. Kết quả kiểm thử (trên PC)

| Bộ test | Kết quả |
|---|---|
| `test_core` (C, ASan + UBSan) | **67 328 kiểm tra, 0 lỗi**: CBOR; 32 manifest COSE; luật; 21 gói v2; cắt điện ở mọi thao tác; delta 2 cặp + 400 patch hỏng; BLE transfer; chữ ký request + bộ đếm; SMP; hiệu chỉnh khớp numpy; drift; **fuzz 220 000 đầu vào** |
| Đối chiếu chéo | chữ ký do C tạo được `reqsig.py` (máy chủ) xác nhận và không dùng lại được với counter/đường dẫn khác; khung SMP do C tạo được thư viện `smp` giải mã |
| `test_infer` (TFLite Micro, ASan) | **39 kiểm tra, 0 lỗi**: self-test 2 mô hình; điểm số khớp Python ≤ 9.3×10⁻⁴; lớp khớp 14/14; arena **3 248 + 1 824 byte**; mô hình **19 784 + 10 656 byte** |
| `pytest` | **14** (ml, tools) + **5** (máy chủ) |
| Firmware thường | **1.31 MB**, vùng 3 MB còn trống 56 % |
| Firmware bảo mật | bootloader đã ký 0xc000 (còn trống 25 %), app **1.38 MB đã ký RSA**, `espsecure verify_signature` OK |
| `run_e2e` | **28/28**: request ký/phát lại, delta (**563 byte thay vì 34 784, 1.6 %**), 5 tấn công, secure_version, canary hỏng tự dừng (2/8 thiết bị), rollout theo nhóm + promote, kênh node với ảnh STM32 thật, dashboard |
| Nút STM32 (Zephyr 4.4.2, sysbuild) | MCUboot **30.8 KB**; app **46.8 KB** (10 % slot 448 KB), RAM 16 KB; SMP qua UART bật; `imgtool verify`: *Image was correctly validated*, phiên bản `0.0.0+1` |
| Mô hình (dữ liệu giả lập) | AE: F1 = 1.0, AUC = 1.0; bộ phân loại (phân tầng): 100 % trên 992 cửa sổ lỗi |

---

## 10. Đo đạc cho báo cáo (khi có phần cứng)

| Chỉ tiêu | Cách lấy |
|---|---|
| F1, AUC, ma trận nhầm lẫn | `ml/out/metrics.json` (dữ liệu thật, chia theo phiên) |
| Thời gian xử lý mỗi cửa sổ | dashboard *proc/window* |
| Thời gian cập nhật: full vs delta, Wi-Fi vs BLE | `duration_ms` trong sự kiện (lý do ghi `full`/`delta`); `ble_update.py` in thời gian và KiB/s |
| Dung lượng truyền: full vs delta | `release.py` in kích thước patch; `describe()` |
| Năng lượng mỗi lần cập nhật | `tools/energy.py` (mJ, mW, mA đỉnh) |
| Tỉ lệ khôi phục khi mất điện | rút nguồn khi đang cập nhật (cả delta), đếm số lần thiết bị chạy đúng bản cũ hoặc mới |
| Phát hiện drift | gắn khối nặng tăng dần, ghi thời điểm sự kiện `drift` |
| Rollout | `fota rollout list`: tried/failed, thời điểm tự dừng |
| Bảo mật | làm lại các kịch bản trong `docs/SECURITY-EVAL.md` với thiết bị thật |

---

## 11. Giới hạn đã biết

- **Chưa chạy trên phần cứng:** BLE, Wi-Fi, ADXL345, rollback của bootloader, eFuse, MCUboot trên STM32 và INA219
  đều cần kiểm chứng trên bo thật.
- **Delta trong bộ giả lập:** `device_sim` luôn tải bản đầy đủ, vì detools không có bản dựng cho Windows. Đường delta
  trên thiết bị được kiểm bằng `test_core` (cùng mã C với firmware), còn máy chủ phát patch được kiểm bằng `run_e2e`.
- **Đường BLE OTA chạy trong luồng host của NimBLE:** cập nhật mô hình (nhỏ) không sao. Firmware dùng chế độ xóa dần
  để tránh rớt kết nối, nhưng nếu kết nối vẫn rớt trên phần cứng thì chuyển phần ghi sang một task riêng.
- **SMP:** mỗi request 256 byte. Tăng `CHUNK` cùng `CONFIG_MCUMGR_TRANSPORT_NETBUF_SIZE` nếu cần nhanh hơn.
- **Máy chủ bị chiếm có thể giữ lại bản cập nhật** (xem SECURITY-EVAL, rủi ro còn lại).

---

## 12. Xử lý sự cố

| Hiện tượng | Nguyên nhân thường gặp |
|---|---|
| Mọi request 401 | chưa `enroll`, sai id, hoặc thiết bị đã bị `revoke`; dấu vân tay khóa không khớp |
| `rejected bad_signature` | firmware build với `update_pub.pem` khác khóa đang ký |
| `rejected secure_version_too_low` | ảnh build với `CONFIG_BOOTLOADER_APP_SECURE_VERSION` thấp hơn bộ đếm eFuse |
| Delta không bao giờ được dùng | `--delta-from` không đúng bản đang chạy trên thiết bị (so SHA-256) |
| `node_update rejected not_in_slot1` | ảnh STM32 ký bằng khóa khác `keys/mcuboot_ec256.pem` |
| `node_update rolled_back` | app STM32 mới không qua self-check (INA219?) nên không tự xác nhận |
| Rollout `halted` | xem sự kiện `rejected`/`rolled_back` của seq đó trên dashboard |
| `ble_update.py`: *aborted: lost data* | sóng yếu: thêm `--reliable` |

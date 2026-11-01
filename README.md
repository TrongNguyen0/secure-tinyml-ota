# Secure TinyML OTA

**Giám sát rung động bằng TinyML trên ESP32-S3, cập nhật an toàn firmware và mô hình AI từ xa qua máy chủ Raspberry Pi 5.**

Đồ án chia làm 2 giai đoạn. Mỗi giai đoạn là một thư mục **tự chạy độc lập**: có firmware, mô hình, công cụ, máy
chủ, kiểm thử và README riêng.

| Thư mục | Học phần | Nội dung |
|---|---|---|
| [giai-doan-1/](giai-doan-1/README.md) | **Đồ án 2** (8 tuần, 2 người) | Hệ thống chạy từ đầu đến cuối: ADXL345 → TinyML trên ESP32-S3 → telemetry; cập nhật firmware và mô hình qua Wi-Fi, ký số, chống hạ cấp, self-test, rollback, chịu mất điện; máy chủ fota trên pi-server |
| [giai-doan-2/](giai-doan-2/README.md) | **Đồ án tốt nghiệp** | Manifest COSE kiểu SUIT, định danh thiết bị và request có chữ ký, cập nhật delta, BLE OTA, rollout canary tự dừng, phân loại kiểu lỗi + hiệu chỉnh + phát hiện drift, nút STM32 (Zephyr + MCUboot) qua SMP, Secure Boot v2 + Flash Encryption + anti-rollback, đo năng lượng, fuzz, CI |

| Tài liệu chung | |
|---|---|
| [docs/DESIGN.md](docs/DESIGN.md) | Thiết kế gốc: bài toán, phần cứng thống nhất, phân chia 2 giai đoạn, chỉ tiêu, tài liệu tham khảo |
| [CHANGELOG.md](CHANGELOG.md) | Lịch sử thay đổi cả 2 giai đoạn: làm gì, vì sao, lỗi nào đã phát hiện và sửa |
| [giai-doan-2/docs/SECURITY-EVAL.md](giai-doan-2/docs/SECURITY-EVAL.md) | Đánh giá bảo mật: 18 kiểu tấn công và bài kiểm thử chứng minh |
| [.github/workflows/ci.yml](.github/workflows/ci.yml) | CI: kiểm thử cả 2 giai đoạn ở mỗi lần push |

## Bắt đầu nhanh (chỉ cần PC)

```bash
python -m venv .venv
.venv/Scripts/pip install -r giai-doan-2/requirements.txt   # đủ cho cả 2 giai đoạn (Linux/macOS: .venv/bin/pip)
bash giai-doan-1/scripts/test_all.sh                        # Giai đoạn 1: ~1.5 phút khi đã có cache
bash giai-doan-2/scripts/test_all.sh                        # Giai đoạn 2
```

Cần Python 3.12, Docker Desktop và Git Bash (trên Windows). Lần đầu, Docker tải image ESP-IDF 5.5.6 (~3 GB). Build
STM32 (`--node`) tải thêm image Zephyr (~7.6 GB).

## Kết quả kiểm thử hiện tại

| | Giai đoạn 1 | Giai đoạn 2 |
|---|---|---|
| Test C (ASan/UBSan) | 1 662 kiểm tra, 0 lỗi | 67 328 kiểm tra, 0 lỗi (gồm fuzz 220 000 đầu vào) |
| Test suy luận (TFLite Micro thật) | 36 / 36 | 39 / 39 |
| pytest | 16 | 19 |
| Đầu-cuối (Caddy + fota thật) | 22 / 22 | 28 / 28 |
| Firmware ESP32-S3 | 1.35 MB | 1.31 MB; bản bảo mật 1.38 MB, đã ký và kiểm chữ ký |
| Nút STM32 (Zephyr + MCUboot) | — | app 46.8 KB, MCUboot 30.8 KB, chữ ký imgtool hợp lệ |

Tất cả chạy trên PC. **Chưa chạy trên phần cứng thật**; bước đó được hướng dẫn trong README của từng giai đoạn.

## Khóa (không bao giờ nằm trong git)

`*/keys/` bị `.gitignore` loại trừ. Khóa riêng nằm trên máy đã tạo ra nó. Hãy sao lưu offline ở 2 nơi: mất khóa thì
các thiết bị đã nạp firmware không còn cập nhật được. Repo chỉ chứa khóa **công khai**
(`firmware/esp32s3/main/update_pub.pem`).

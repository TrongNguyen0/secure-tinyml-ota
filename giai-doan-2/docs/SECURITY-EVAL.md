# Đánh giá bảo mật — Giai đoạn 2

Mỗi dòng: kẻ tấn công làm gì, hệ thống chặn bằng cơ chế nào, **bài kiểm thử nào chứng minh**, và kết quả lần chạy gần
nhất. Chạy lại toàn bộ: `bash scripts/test_all.sh`.

## 1. Mô hình kẻ tấn công

| Kẻ tấn công | Khả năng giả định |
|---|---|
| A1 — Trên đường truyền | Đọc, sửa, chặn, phát lại gói tin giữa thiết bị và máy chủ |
| A2 — Chiếm máy chủ Pi | Toàn quyền với `artifacts/`, cơ sở dữ liệu, mã nguồn máy chủ; **không có** khóa ký (khóa nằm offline) |
| A3 — Ở gần thiết bị (BLE) | Kết nối BLE, gửi dữ liệu tùy ý |
| A4 — Có thiết bị trong tay | Đọc/ghi flash qua dây, cắm/rút nguồn |
| A5 — Thiết bị giả | Biết id của thiết bị thật, gửi request tới API |

## 2. Ma trận tấn công

| # | Tấn công | Kẻ | Cơ chế chặn | Kiểm chứng | Kết quả |
|---|---|---|---|---|---|
| 1 | Manifest ký bằng khóa lạ | A1, A2 | COSE_Sign1 ES256, khóa công khai nhúng trong firmware | `test_core` (mf_wrong_key), `run_e2e` "foreign signature" | Chặn |
| 2 | Sửa 1 bit trong manifest đã ký | A1, A2 | Chữ ký phủ toàn bộ payload | `test_core` (mf_tampered), `run_e2e` "manifest edited" | Chặn |
| 3 | Tráo file firmware/mô hình | A2 | SHA-256 trong manifest đã ký; URL tải suy ra từ hash, không từ máy chủ | `test_core` (store), `run_e2e` "blob swapped" | Chặn |
| 4 | Phát lại manifest cũ (hạ cấp) | A1, A2 | `seq` phải tăng, lưu trong NVS | `test_core` policy, `run_e2e` "old manifest replayed" | Bỏ qua |
| 5 | Cài lại firmware cũ có lỗ hổng bằng dây | A4 | Secure Boot v2 + bộ đếm `secure_version` trong eFuse (bootloader từ chối) | build `build_secure.sh` + `run_e2e` "secure_version below eFuse counter" (logic); trên chip: thủ tục README | Chặn (logic đã kiểm; eFuse cần phần cứng) |
| 6 | Mô hình ký đúng nhưng hỏng / lắp ghép sai | A2 (nhân viên lỗi) | Golden self-test: điểm số + lớp phân loại | `test_infer`, `run_e2e` "signed but broken model" | Chặn, giữ mô hình cũ |
| 7 | Patch delta hỏng hoặc áp sai bản gốc | A1, A2 | Hash của patch **và** hash của ảnh kết quả | `test_core` delta: 400 patch hỏng → 332 lỗi, 15 ảnh sai (bị hash chặn), 53 vô hại; sai bản gốc → phát hiện | Không bao giờ cài ảnh sai |
| 8 | Mất điện bất kỳ lúc nào khi cập nhật | A4 | A/B + một lần ghi NVS nguyên tử; bootloader rollback | `test_core` cắt điện ở mọi thao tác (kể cả bước flush) | Luôn khởi động vào bản hợp lệ |
| 9 | Request API giả danh thiết bị | A5 | Chữ ký ECDSA của khóa sinh trên chip | `pytest` server "stranger", `check_from_c` | Chặn (401) |
| 10 | Phát lại request đã bắt được | A1 | Bộ đếm tăng nghiêm ngặt, cập nhật nguyên tử | `pytest` replay, `run_e2e` "replayed request" | Chặn (401) |
| 11 | Sửa body / đổi đường dẫn của request | A1 | Chữ ký phủ method, path, counter, SHA-256(body) | `pytest` tampered/path, `check_from_c` | Chặn |
| 12 | Máy chủ bị chiếm phát bản canary độc hại | A2 | Không ký được (1, 2); bản hỏng ký đúng: canary + tự dừng khi tỉ lệ lỗi vượt ngưỡng | `run_e2e` "bad canary auto-halted" | Chỉ 2/8 thiết bị thử, đợt tự dừng |
| 13 | Gửi dữ liệu rác qua BLE OTA | A3 | Manifest kiểm trước khi nhận payload; offset liên tục; độ dài khớp | `test_core` blexfer | Chặn, hủy cài đặt |
| 14 | Đổi cấu hình Wi-Fi/URL qua BLE | A3 | Chỉ trong 5 phút đầu sau khi bật + kết nối mã hóa | cần phần cứng | — |
| 15 | Dữ liệu méo mó vào bộ phân tích (manifest, gói, khung SMP) | A1, A2, A3 | Bộ phân tích có kiểm biên, độ sâu, độ dài; fuzz | `test_core` fuzz: 220 000 đầu vào biến đổi, ASan/UBSan | Không crash, không chấp nhận nội dung giả |
| 16 | Đọc mô hình/khóa từ flash | A4 | Flash Encryption (vùng mô hình `encrypted`), NVS mã hóa bằng khóa HMAC trong eFuse | build cấu hình bảo mật; trên chip: thủ tục README | Cấu hình đã build; cần phần cứng để xác nhận |
| 17 | Payload JSON xấu (NaN, kiểu sai, HTML) | A5 | Pydantic, từ chối NaN, escape HTML, giới hạn 64 KB ở Caddy | `pytest` server | Chặn (422) |
| 18 | Cập nhật STM32 bằng ảnh giả | A2 | Manifest COSE (gateway) **và** chữ ký MCUboot (imgtool) trên node | `release.py node` kiểm header; MCUboot từ chối ảnh sai chữ ký ("not_in_slot1") | Hai lớp |

## 3. Rủi ro còn lại (chấp nhận, ghi rõ trong báo cáo)

- **Máy chủ bị chiếm có thể giữ lại bản cập nhật** (không phát bản mới): chữ ký không chống được việc "không gửi".
  Phát hiện được nhờ dashboard/telemetry cho thấy thiết bị đứng ở phiên bản cũ.
- **Just Works BLE** không chống MITM trong lúc ghép đôi; hạn chế bằng cửa sổ 5 phút, và OTA qua BLE vẫn an toàn nhờ
  chữ ký manifest.
- **Khóa ký nằm trên máy của nhóm**: lộ khóa = mất toàn bộ đảm bảo. Giữ offline, sao lưu 2 nơi; GĐ sau có thể dùng
  khóa phần cứng (YubiKey/HSM) hoặc ngưỡng chữ ký (2 trong 3).
- **Tấn công từ chối dịch vụ** vào máy chủ (Cloudflare chắn phần lớn) và vào BLE (gây nhiễu) không thuộc phạm vi.
- **eFuse/Secure Boot chưa thử trên chip**: cấu hình build và chữ ký đã kiểm; quy trình đốt eFuse phải làm trên bo
  riêng theo README.

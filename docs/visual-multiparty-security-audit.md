# Visual Stamp, QR Verification & Multi-Party Signing — Security Audit

**Ngày đánh giá**: 27/11/2026  
**Phạm vi**: Feature A (Visual Signature Stamp & QR Reservation), Feature B (Multi-Party Signing Workflow, `SignedManifestV3`, `workflow-package-v3.json`), Security Headers & LAN QR Configuration.

---

## 1. Phân tích 5 nhóm rủi ro trọng yếu & Biện pháp kiểm soát đã triển khai

### Rủi ro 1 — QR in vĩnh viễn trong tệp PDF khi bị thu hồi (`REVOKED`)
- **Bản chất**: QR đã nhúng vào luồng PDF của phiên bản `v2` gắn liền với mã băm SHA-256 của PDF đó. Nếu quản trị viên/chủ tài liệu thu hồi QR hoặc khóa ký sau này, tệp PDF đã tải về máy ngoài hệ thống vẫn chứa ảnh QR cũ; không thể thay đổi ảnh QR bên trong PDF mà vẫn giữ nguyên chữ ký cũ.
- **Kiểm soát đã triển khai & xác minh**:
  - QR được đặt chỗ ở trạng thái `RESERVED` trước khi đóng dấu (`POST /api/v1/documents/{id}/qr-reservations`).
  - Endpoint công khai `GET /api/v1/verify/share/{token}` trả **HTTP 404** khi QR ở trạng thái `RESERVED` (kể cả khi quy trình mới ký được `1/2` người — đã chứng minh `qrStatusBeforeWorkflow=404`, `qrStatusAfterAliceOnly=404` trong Chrome E2E).
  - Sau khi thu hồi (`REVOKED`), `ShareToken.revoked_at` được cập nhật nguyên tử; truy vấn xác minh QR cũ trả `404`.
  - Để phát hành mã QR mới, chủ sở hữu phải đóng dấu tạo phiên bản PDF mới và ký lại bộ chữ ký mới để bảo toàn chuỗi toàn vẹn SHA-256.

### Rủi ro 2 — Nhiều người cùng ký một PDF với hai Private Key độc lập
- **Bản chất**: Cần chứng minh Alice và Bob ký trên cùng `document_sha256`, bằng hai cặp khóa RSA-PSS 3072-bit riêng biệt sinh trên thiết bị/profile độc lập, không thể ký thay nhau hoặc replay nonce.
- **Kiểm soát đã triển khai & xác minh**:
  - Server tạo `WorkflowSigningSession` gắn chặt `(signing_nonce, workflow_id, participant_id, user_id, key_id, manifest_sha256)` và tiêu thụ nonce một lần bên trong `BEGIN IMMEDIATE`.
  - Chrome E2E chạy hai hồ sơ trình duyệt tách biệt hoàn toàn (`chrome-alice`, `chrome-bob`), sinh khóa riêng qua WebCrypto IndexedDB trên từng profile và ký trên cùng phiên bản PDF `dc5ccb64...` (`179,156` bytes).
  - Hai chữ ký ghi nhận hai `key_fingerprint` khác nhau (`cb7020a68d95c966841584ab9942f7460778912a9a7c5a9155612a9c4c65af4b` và `a483387f3f58fff77cd5746215b0927d51b090b67913a313c68f29ad5b7023b`).

### Rủi ro 3 — Tính nguyên tử khi người ký cuối hoàn tất & kích hoạt QR
- **Bản chất**: Với 2 người bắt buộc ký, người đầu tiên ký xong không được làm quy trình chuyển sang `COMPLETED` hay mở khóa QR; tương tự nếu lỗi xảy ra khi cập nhật song song ở DB SQLite.
- **Kiểm soát đã triển khai & xác minh**:
  - Chế độ tuần tự (`SEQUENTIAL`) khóa lượt người sau đến khi người trước `SIGNED` (trong UI hiển thị `Chưa đến lượt`); sau bước 1 trạng thái là `PARTIALLY_SIGNED` (`1/2 đã ký`), QR giữ nguyên `404`.
  - Khi người ký cuối hoàn tất (`2/2`), quy trình chuyển `COMPLETED` và kích hoạt `QrReservation -> ACTIVATED` (`200 OK`).
  - Trong bộ regression backend (`tests/test_visual_and_multiparty.py`), kiểm thử đa tiến trình SQLite (`multiprocess`) và kiểm thử tách lỗi hậu-commit chứng minh không có tình trạng nửa hoàn tất hay đánh tráo lượt.

### Rủi ro 4 — Ranh giới ngữ nghĩa giữa Visual Stamp và PAdES
- **Bản chất**: Con dấu hình ảnh vẽ lên PDF trước khi ký chỉ mang tính trực quan (không phải chữ ký nhúng PKCS#7/PAdES chuẩn PDF); nếu hiển thị chữ "Đã ký" ngay trên bản nháp trước khi ký có thể gây hiểu nhầm.
- **Kiểm soát đã triển khai & xác minh**:
  - Template mặc định và khung xem trước ghi rõ `"Vị trí ký dự kiến · Xác minh qua QR"` (`VisualSignatureEditor.tsx` & `pdf_stamp_service.py`).
  - Hệ thống tách bạch tính hợp lệ toán học RSA-PSS-3072 + RFC 8785 JCS (`VALID`), độ tin cậy khóa (`SELF_DECLARED_KEY_UNVERIFIED_IDENTITY` vs `INTERNAL_CA_TRUSTED`) và dấu thời gian RFC 3161 (`NOT_PRESENT` vs `VALID_INTERNAL_TSA`).

### Rủi ro 5 — Giả mạo `workflow-package-v3.json` & Tương thích ngược
- **Bản chất**: Kẻ tấn công tải gói `workflow-package-v3.json` rồi chỉnh `signing_mode`, hoặc xóa người ký thứ 3 khỏi `workflow_policy.required_signers` và `attestations` để biến 2/3 thành 2/2.
- **Kiểm soát đã triển khai & xác minh**:
  - Toàn bộ cấu trúc `workflow_policy` (`workflow_id`, `document_id`, `document_version_id`, `document_sha256`, `signing_mode`, `completion_policy`, `require_pki`, `require_tsa`, `required_signers`) được băm chuẩn hóa RFC 8785 thành `workflow_policy_sha256` và nhúng bên trong **từng** `SignedManifestV3` mà mỗi người ký ký số bằng RSA-PSS.
  - Khi gọi `POST /api/v1/workflows/verify-package`:
    - Tệp PDF bị sửa 1 byte → `INTEGRITY_COMPROMISED`.
    - Sửa `workflow_policy.signing_mode` → `POLICY_TAMPERED`.
    - Cắt bớt 1 người khỏi `required_signers` & `attestations` → `POLICY_TAMPERED` (do không còn khớp `workflow_policy_sha256` trong chữ ký gốc).
  - Tất cả test v1/v2, ShareToken đơn lẻ và chữ ký hiện hữu vẫn đạt `470/470` trong regression suite.

---

## 2. Phát hiện thực tế trong quá trình E2E & Đã khắc phục

1. **Bug trạng thái UI trong `frontend/src/pages/Workflows/index.tsx`**: Khi người dùng bấm lại vào mục quy trình đang được chọn ở cột danh sách bên trái, handler `onClick` reset `previewVerifiedHash` về chuỗi rỗng `''` trong khi `<PDFViewer key={...}>` không remount (do `key` không đổi), khiến `onVerified` không chạy lại và nút `Ký số bằng WebCrypto ngay` bị vô hiệu hóa vĩnh viễn cho đến khi tải lại trang. Đã khắc phục bằng guard `if (w.id === selectedId) return;` và xác nhận qua Chrome E2E + toàn bộ bộ test frontend.

---

## 3. Đánh giá bảo mật cấu hình LAN & Quyền riêng tư QR (Task 5)

| Hạng mục | Cấu hình hiện tại trong repo | Đánh giá an ninh |
| :--- | :--- | :--- |
| `PUBLIC_APP_BASE_URL` | `http://localhost:5173` (`.env`) | Ràng buộc chặt bởi `@field_validator` trong `backend/app/core/config.py`: chỉ nhận `http`/`https`, cấm credentials, query, fragment, `..` traversal. An toàn cho local demo, không mở LAN ngầm. |
| `CORS_ORIGINS` | `http://localhost:5173` (`.env`) | `CORSMiddleware` không dùng wildcard `*`, khớp đúng origin cục bộ. |
| `frontend/vite.config.ts` | `host: 'localhost'`, `port: 5173`, proxy `/api` → `http://localhost:8000` | Không bind `0.0.0.0`, tránh phơi bày công cụ dev lên mạng nội bộ. |
| Security Headers & Privacy | `backend/app/main.py`, `backend/app/public_demo.py`, `frontend/index.html` | Đặt `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`. |
| Redaction Token Log | `SensitivePathFilter` trong `backend/app/main.py` | Che token 43 ký tự tại `/api/v1/verify/share/<redacted>` trong Uvicorn access logs; `public_demo.py` chỉ mount trang xem công khai và `public_router`, trả `404` cho mọi API nội bộ. |
| Hạn chế WebCrypto trên HTTP LAN | — | Trình duyệt chặn `window.crypto.subtle` trên non-HTTPS trừ `localhost`/`127.0.0.1`. Do đó thao tác **ký số** luôn phải thực hiện trên `localhost`, chỉ trang **xác minh QR công khai** được mở qua `LAN_DEMO` (`public_demo`) khi người dùng chủ động kích hoạt. |

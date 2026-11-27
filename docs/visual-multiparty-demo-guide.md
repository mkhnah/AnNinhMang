# Hướng dẫn Demo Trực quan — Đóng dấu PDF, Mã QR & Quy trình Ký Nhiều Người

**Phạm vi**: Hướng dẫn vận hành trực tiếp trên Windows với dữ liệu mẫu không nhạy cảm.  
**Lưu ý trạng thái hiện tại**: Giao diện Chrome desktop và mobile viewport (`390x844`) đã được kiểm chứng tự động (**BROWSER_DEMO_VERIFIED**). Quét camera bằng điện thoại vật lý trong mạng LAN chưa thực hiện ở phiên kiểm thử này (**MOBILE_CAMERA_NOT_TESTED**).

---

## 1. Khởi chạy chế độ Local Demo an toàn (Mặc định)

Mở 2 cửa sổ PowerShell tại `C:\Users\ADMIN\.gemini\antigravity\scratch\AnNinhMang`:

1. **Terminal 1 — Backend FastAPI (`127.0.0.1:8000`)**:
   ```powershell
   .\venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers
   ```
2. **Terminal 2 — Frontend Vite (`http://localhost:5173`)**:
   ```powershell
   npm --prefix frontend run dev -- --host localhost --port 5173
   ```

> **Nguyên tắc an ninh**: Người dùng ký số luôn thao tác trên `http://localhost:5173` vì WebCrypto (`crypto.subtle`) chỉ khả dụng trong ngữ cảnh bảo mật (`localhost` hoặc HTTPS).

---

## 2. Kịch bản Demo 10 bước

1. **Chuẩn bị khóa ký WebCrypto (2 tài khoản)**:
   - Đăng nhập **Alice** trên hồ sơ trình duyệt 1 (`http://localhost:5173`), vào **Khóa ký**, tạo cặp khóa **RSA-PSS 3072-bit** (lưu IndexedDB).
   - Đăng nhập **Bob** trên cửa sổ trình duyệt tách biệt (hoặc Incognito/hồ sơ Chrome khác), tạo cặp khóa **RSA-PSS 3072-bit** riêng cho Bob.
2. **Tải lên PDF & Mở Trình chỉnh sửa trực quan**:
   - Ở tài khoản Alice, tải lên hợp đồng PDF mẫu (có thể dùng PDF nhiều trang hoặc trang xoay 90°).
   - Mở chi tiết tài liệu → bấm **Đóng dấu & QR**.
3. **Đặt chỗ QR xác minh trước khi ký**:
   - Bấm **Tạo đặt chỗ QR xác minh** → hệ thống trả trạng thái `RESERVED` và sinh URL xác minh có entropy 256-bit.
   - Có thể kiểm thử mở URL này trước khi ký: hệ thống trả **404** để tránh xác nhận giả khi tài liệu chưa hoàn tất chữ ký.
4. **Kéo thả, đổi kích thước & đặt khung chữ ký tiếng Việt Unicode**:
   - Kéo khung chữ ký bằng chuột, kéo góc dưới-phải để thay đổi kích thước, thử nút phóng to/thu nhỏ (`ZoomIn` / `ZoomOut`).
   - Nhập tên người ký tiếng Việt có dấu (ví dụ: `Nguyễn Văn Ánh — Giám đốc`), chuyển sang trang 2 (kể cả trang xoay 90°) để đặt thêm khung cho người ký thứ 2.
5. **Xuất phiên bản PDF có dấu & khóa trạng thái `READY_TO_SIGN`**:
   - Bấm **Xuất PDF có dấu** → hệ thống sinh `Phiên bản 2` chứa khung dự kiến ký và mã QR nhúng tĩnh.
6. **Tạo quy trình ký tuần tự (`SEQUENTIAL`) & Gắn đặt chỗ QR**:
   - Vào **Quy trình ký** → **Tạo quy trình mới**, chọn tài liệu vừa đóng dấu (`Phiên bản 2`), chọn chế độ **Tuần tự**, nhập email Alice (#1) và Bob (#2), chọn mục **Gắn đặt chỗ QR**, bấm **Tạo & Gửi lời mời**.
7. **Alice ký bước 1**:
   - Trên trình duyệt của Alice, mở quy trình vừa tạo, chờ PDF preview hoàn tất băm toàn vẹn rồi bấm **Ký số bằng WebCrypto ngay**.
   - Tiến độ chuyển `1/2 đã ký` (`Đang ký một phần`), QR vẫn trả **404**. Bob nhìn thấy nút ký đã mở khóa; trước bước này Bob bị chặn bởi trạng thái `Chưa đến lượt`.
8. **Bob ký bước 2 & Hoàn tất quy trình**:
   - Trên trình duyệt của Bob, mở quy trình, bấm **Ký số bằng WebCrypto ngay**.
   - Quy trình chuyển sang **Hoàn tất** (`2/2 đã ký`), QR tự động chuyển `RESERVED` → `ACTIVATED`.
   - Bấm **Xác minh đa chữ ký** → kết quả hiển thị `ALL_VALID` với 2 `key_fingerprint` độc lập.
9. **Mở liên kết QR xác minh công khai**:
   - Mở URL `/verify/share/<token>` trên trình duyệt (kể cả ẩn danh không đăng nhập) → hiển thị `Đã xác minh`, thông tin phiên bản `2`, tính hợp lệ mật mã & toàn vẹn tài liệu.
10. **Chứng minh chống giả mạo gói ngoại tuyến (`workflow-package-v3.json`)**:
    - Bấm **Gói đa chữ ký** để xuất tệp JSON v3.
    - Thử thay 1 byte của PDF hoặc sửa `signing_mode` / cắt bớt người ký trong `workflow_policy` → endpoint xác minh độc lập `POST /api/v1/workflows/verify-package` phát hiện ngay `INTEGRITY_COMPROMISED` hoặc `POLICY_TAMPERED` nhờ `workflow_policy_sha256` được ký bên trong từng manifest.

---

## 3. Hướng dẫn cấu hình khi muốn demo quét QR bằng điện thoại trên mạng LAN (Tùy chọn người dùng tự bật)

> **Lưu ý**: Repo mặc định giữ `localhost` và **không** mở cổng hay firewall tự động. Nếu muốn trình diễn quét QR bằng camera điện thoại trên cùng Wi-Fi không bật Client Isolation, người dùng chủ động thực hiện các bước sau với tài liệu demo không chứa dữ liệu nhạy cảm:

1. Kiểm tra IP LAN nội bộ của máy Windows bằng `ipconfig` (ví dụ `192.168.1.50`).
2. Trước khi tạo QR reservation / đóng dấu PDF, tạm cập nhật `.env`:
   - `PUBLIC_APP_BASE_URL=http://<IP_LAN_CỦA_MÁY>:5174`
   - Khởi động lại backend `127.0.0.1:8000` để nạp URL cơ sở mới cho mã QR.
   - Đảm bảo `CORS_ORIGINS` không mở `*` (public QR entry point phục vụ SPA và API cùng origin).
3. Build frontend (`npm --prefix frontend run build`) và khởi chạy entry point công khai `backend.app.public_demo:app` chỉ phục vụ trang `/verify/share/{token}` và `/api/v1/verify/share/{token}` trên `<IP_LAN>:5174` (nhả cổng Windows Firewall nội bộ cho private network nếu Windows hỏi).
4. **Giới hạn cần lưu ý**: Không dùng giao diện ký WebCrypto qua IP LAN HTTP vì trình duyệt chặn `crypto.subtle` ngoài `localhost`/HTTPS; chỉ dùng trình duyệt điện thoại để mở liên kết xác minh QR công khai, và tắt/khôi phục `.env` về `http://localhost:5173` sau khi demo.

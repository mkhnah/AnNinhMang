# Báo cáo Kiểm thử — Visual Signature Stamp, QR Verification & Multi-Party Signing (Windows Release Gate)

**Ngày kiểm thử**: 27/11/2026  
**Trạng thái phát hành**: **READY_FOR_BROWSER_DEMO** · **BROWSER_DEMO_VERIFIED** · **MOBILE_CAMERA_NOT_TESTED**

---

## 1. Bảng tổng hợp các Gate tự động & E2E

| Gate / Lệnh kiểm tra | Phạm vi | Thời điểm chạy | Kết quả quan sát thực tế |
| :--- | :--- | :--- | :--- |
| `.\venv\Scripts\python.exe -m pytest tests/phase2/test_storage.py tests/phase6/test_parser_diagnostics.py -q --tb=short` | Windows NTFS ACL, junction, atomic write & PDF parser CPU budget | Sau khi sửa `local.py` và `pdf_validator.py` | **19 passed, 0 failed** (1 warning) |
| `.\venv\Scripts\python.exe -m pytest tests/ -q --tb=short` | Toàn bộ Backend (Phase 1–7, PKI, RFC 3161 TSA, Visual Stamp, Multi-Party, Windows Security) | Sau lần sửa Python cuối cùng (môi trường cô lập temp DB/storage) | **470 passed, 0 failed, 0 skipped** (4 warnings, 305.00s) |
| `.\venv\Scripts\python.exe -m alembic check` | Schema SQLite & migration history | Sau toàn bộ sửa đổi backend | **No new upgrade operations detected** (head `b2f000000012`) |
| `.\frontend\node_modules\.bin\tsc.cmd -p frontend\tsconfig.json --noEmit` | TypeScript strict typecheck toàn bộ frontend | Sau lần sửa cuối (`Workflows/index.tsx`) | **Exit 0 (0 errors)** |
| `npm --prefix frontend test` | Vitest suite (WebCrypto, SignModal, KeyManagement, PublicShare, Admin, Workflows...) | Sau lần sửa cuối (`Workflows/index.tsx`) | **17 test files passed, 146 tests passed** (24.01s) |
| `npm --prefix frontend run build` | Vite production bundle (`tsc && vite build`) | Sau lần sửa cuối (`Workflows/index.tsx`) | **PASS** (1,822 modules, built in 3.74s) |
| `node scripts/chrome_e2e_qa.mjs` | Real Chromium headless CDP với 2 Chrome profiles tách biệt (Alice & Bob) + backend/Vite cô lập | Sau bản sửa `Workflows/index.tsx` | **PASS (`CHROME_E2E_SUCCESS`)** — 7 ảnh PNG lưu tại `docs/qa/` |
| Quét QR bằng camera điện thoại thật qua Wi-Fi/LAN | Kết nối thiết bị di động vật lý tới LAN IP | — | **MOBILE_CAMERA_NOT_TESTED** (chỉ giả lập viewport `390x844` trong Chrome E2E) |

---

## 2. Kết quả chi tiết Chrome E2E (`scripts/chrome_e2e_qa.mjs`)

1. **Tạo tài khoản & Sinh khóa WebCrypto độc lập**:
   - Hai profile Chrome riêng (`chrome-alice`, `chrome-bob`) đăng nhập và sinh cặp khóa **RSA-PSS-3072** riêng trong IndexedDB từng trình duyệt (`cb7020a6...` cho `Nguyễn Văn Ánh`, `a483387f...` cho `Trần Minh Bảo`).
2. **Visual Signature Editor & PDF đa trang xoay 90° (`e2e_contract.pdf`)**:
   - Tạo đặt chỗ QR trước khi đóng dấu (`RESERVED`), giữ nguyên **HTTP 404** trước khi quy trình hoàn tất (`qrStatusBeforeWorkflow=404`).
   - Phóng to zoom (`115%`), nhập tên Unicode tiếng Việt (`Nguyễn Văn Ánh — Giám đốc`), kéo thả vị trí và kéo góc resize bằng chuột thực qua CDP; chuyển trang 2 (`Trang 2 / 2`, xoay 90°), đặt khung ký thứ hai và bấm `Xuất PDF có dấu`.
   - Sinh `Phiên bản 2` dài `179,156` bytes với mã băm khớp tuyệt đối giữa backend và bytes tải xuống (`dc5ccb64aa7188b757bfe620fc8bc3528d2669b500deb5f76dc698c40c7af08c`).
3. **Ký tuần tự (`SEQUENTIAL`) & Kích hoạt QR có điều kiện**:
   - Alice ký bước 1 → quy trình ở trạng thái `1/2 đã ký`, mã QR vẫn trả **HTTP 404** (`qrStatusAfterAliceOnly=404`).
   - Bob đăng nhập trên trình duyệt thứ hai, ký bước 2 → quy trình chuyển **Hoàn tất** (`2/2 đã ký`), xác minh đa chữ ký trả `ALL_VALID`, và liên kết QR công khai mở khóa **HTTP 200** (`qrStatusAfterBobCompleted=200`).
4. **Ký song song (`PARALLEL`) & Giao diện di động (`390x844`)**:
   - Tạo `E2E Parallel Contract` (`PARALLEL`), Bob (bước #2) ký trước thành công (`1/2 đã ký`), sau đó Alice ký thứ hai để hoàn tất (`2/2 đã ký`). Xác nhận fix bug khi bấm lại quy trình đang chọn ở danh sách bên trái không làm khóa nút ký.
   - Chụp ảnh màn hình `/verify/share/{token}` ở cả desktop và mobile viewport (`390x844`).
5. **Kiểm chứng chống giả mạo gói ngoại tuyến (`workflow-package-v3.json`)**:
   - Gói gốc + PDF gốc → `ALL_VALID`.
   - PDF bị lật 1 bit cuối tệp → `INTEGRITY_COMPROMISED`.
   - Sửa `workflow_policy.signing_mode` thành `PARALLEL` → `POLICY_TAMPERED`.
   - Cắt bỏ người ký Bob khỏi `required_signers` & `attestations` → `POLICY_TAMPERED` (bảo vệ bằng `workflow_policy_sha256` trong từng chữ ký).

---

## 3. Ảnh chụp bằng chứng Chrome E2E (`docs/qa/`)

- `docs/qa/01_visual_editor_dragged.png` — Trình chỉnh vị trí khung chữ ký & đặt chỗ QR `RESERVED`, zoom 115%, tên Unicode tiếng Việt.
- `docs/qa/02_visual_editor_page2_rotated.png` — Trang 2/2 (xoay 90°) đặt thêm khung ký.
- `docs/qa/03_stamped_version_created.png` — Xuất `Phiên bản 2` sau đóng dấu trực quan.
- `docs/qa/04_workflow_alice_signed.png` — Alice hoàn tất bước 1/2 ký tuần tự (`Ký số thành công`).
- `docs/qa/05_workflow_completed_verified.png` — Bob hoàn tất bước 2/2 (`Hoàn tất`, `2/2 đã ký`).
- `docs/qa/06_qr_share_verified.png` — Trang `/verify/share/{token}` hiển thị `Đã xác minh` ở chế độ Desktop.
- `docs/qa/07_qr_mobile_viewport.png` — Trang `/verify/share/{token}` ở viewport di động `390x844`.

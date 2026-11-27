# Windows Security Compatibility & Release Verification Report

**Dự án**: DocSign — Nghiên cứu và Xây dựng Hệ thống Ký số và Xác thực Tài liệu Điện tử  
**Ngày kiểm chứng**: 27/11/2026  
**Môi trường kiểm thử**: Windows 11 (NTFS), Python Virtual Environment (`.\venv\Scripts\python.exe`), Node.js + Vite + Chromium CDP

---

## 1. Tóm tắt kết quả

Toàn bộ 6 failures đặc thù Windows trước đây đã được xác định nguyên nhân gốc và xử lý trực tiếp ở tầng ứng dụng (`backend/app/storage/local.py` và `backend/app/services/pdf_validator.py`), **không nới lỏng assertion và không bypass kiểm tra bảo mật**:

| Thành phần | Lỗi baseline trên Windows | Nguyên nhân kỹ thuật | Cách khắc phục tầng ứng dụng | Kết quả sau sửa |
| :--- | :--- | :--- | :--- | :--- |
| **Storage NTFS ACL & Atomic Write** (`tests/phase2/test_storage.py`) | 5 failures liên quan phân quyền `0o600`, reparse junction và atomic overwrite | `os.chmod(0o600)` trên Windows không giới hạn NTFS ACL; `os.path.islink()` không bắt được NTFS Directory Junction của user không có SeCreateSymbolicLinkPrivilege; fallback `os.replace` phá vỡ đảm bảo không ghi đè của `os.link` | Dùng `icacls` (`inheritance:r`, chỉ cấp quyền cho user hiện tại + `SYSTEM` + `Administrators`), kiểm tra `FILE_ATTRIBUTE_REPARSE_POINT` trên toàn bộ chuỗi thư mục cha, mở tệp với `O_CREAT \| O_EXCL` và bỏ fallback `os.replace` | **18/18 PASS** (`test_storage.py`) |
| **PDF Parser CPU Budget** (`tests/phase6/test_parser_diagnostics.py`) | 1 failure `test_real_cpu_budget_signal_is_logged_without_input` | Python venv trên Windows dùng process launcher trung gian (`cpu_times=0.0s`, RSS ~4MB) làm tiến trình giám sát không thấy CPU/RAM thực của child worker; Windows cũng không có tín hiệu `SIGXCPU` của POSIX | Cộng dồn `cpu_times()` và `memory_info().rss` trên `[monitor, *monitor.children(recursive=True)]`, ngắt toàn bộ cây tiến trình con khi vượt `PDF_CPU_SECONDS` (`reason="cpu_limit"`) | **PASS** (`cpu_sample_seconds=1.015625`, `wall_seconds=1.023217`) |

---

## 2. Chi tiết kỹ thuật Task 1 — Windows Local Storage Security (`backend/app/storage/local.py`)

### 2.1. Kiểm tra NTFS Reparse Point & Junction
- Trên Windows, người dùng tiêu chuẩn không có đặc quyền `SeCreateSymbolicLinkPrivilege` vẫn có thể tạo **NTFS Junction** (`_winapi.CreateJunction`). Hàm `os.path.islink()` trả về `False` cho junction.
- `_is_reparse_or_symlink(path)` kiểm tra kết hợp `os.path.islink(path)` và cờ `stat.FILE_ATTRIBUTE_REPARSE_POINT` từ `os.lstat(path).st_file_attributes`.
- `_assert_safe_windows_path(target)` duyệt mọi thành phần đường dẫn từ gốc lưu trữ tới đích để chặn tấn công thoát thư mục qua junction hoặc symlink.

### 2.2. Thực thi NTFS ACL thực chất qua `icacls`
- Hàm `_restrict_windows_acl(path, directory=...)` thực thi:
  ```text
  icacls <path> /inheritance:r /grant:r "<CURRENT_USER>:F" "*S-1-5-18:F" "*S-1-5-32-544:F"
  ```
- Loại bỏ toàn bộ quyền kế thừa (`Users`, `Everyone`, `Authenticated Users`), chỉ giữ lại chủ sở hữu hiện tại, `NT AUTHORITY\SYSTEM` (`*S-1-5-18`) và `BUILTIN\Administrators` (`*S-1-5-32-544`), với cờ `(OI)(CI)` cho thư mục lưu trữ.
- `tests/phase2/test_storage.py` xác minh thực tế đầu ra `icacls` không chứa `Everyone` hay `BUILTIN\Users` và kiểm thử tạo junction qua `_winapi.CreateJunction` bị từ chối truy cập.

### 2.3. Ghi tệp nguyên tử không ghi đè
- Tạo tệp tạm bằng `os.open(..., os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)` và liên kết cứng bằng `os.link(temp_path, dest_path)`.
- Đã loại bỏ fallback `os.replace()` khi `os.link()` báo trùng đích, đảm bảo tính bất biến phiên bản PDF (`IMMUTABLE`).

---

## 3. Chi tiết kỹ thuật Task 2 — Windows PDF Parser CPU & Memory Guard (`backend/app/services/pdf_validator.py`)

- Khi gọi `venv\Scripts\python.exe pdf_worker.py` trên Windows, PID trực tiếp từ `subprocess.Popen` là trình launcher (~4MB RSS, 0s CPU). Toàn bộ CPU parsing nằm ở tiến trình con.
- Vòng giám sát `psutil` thu thập:
  - `procs = [monitor, *monitor.children(recursive=True)]`
  - Tổng RSS (`peak_rss_sample_bytes`) và tổng thời gian CPU (`cpu_sample_seconds`) trên cả cây tiến trình.
  - Ngưỡng `over_cpu = os.name != "posix" and cpu_seconds > settings.PDF_CPU_SECONDS`, kích hoạt ngắt cây tiến trình con trước khi kết thúc worker với `reason = "cpu_limit"`.
- Kiểm thử đo đạc thực tế trên Windows với `PDF_CPU_SECONDS=1` ghi nhận:
  - `reason=cpu_limit`
  - `cpu_sample_seconds=1.015625`
  - `wall_seconds=1.023217`
  - `peak_rss_sample_bytes=18083840`

---

## 4. Kết quả kiểm chứng trên Windows sau sửa đổi

- Targeted suite (`pytest tests/phase2/test_storage.py tests/phase6/test_parser_diagnostics.py -q --tb=short`): **19 passed, 0 failed**.
- Full backend suite trong môi trường cô lập (`pytest tests/ -q --tb=short`): **470 passed, 0 failed, 0 skipped** (4 warnings).
- `alembic check`: **No new upgrade operations detected** (head `b2f000000012`).
- Cơ sở dữ liệu thật `data/db/docsign.db`, tài liệu người dùng và thư mục `.docsign-ca` / `.docsign-tsa` không bị chỉnh sửa hoặc xóa bởi bộ kiểm thử.

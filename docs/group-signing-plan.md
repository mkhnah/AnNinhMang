# Kế hoạch triển khai ký số theo nhóm và cá nhân

## Mục tiêu

Mỗi nhóm hoạt động như một công ty có thư mục dùng chung, thành viên và quyền ký riêng. Khi người được cấp quyền ký đại diện, chữ ký được tạo bằng khóa của nhóm. Hệ thống ghi lại ai thực hiện, ký phiên bản nào và ký lúc nào. Ví dụ, kết quả hiển thị **Chữ ký của Công ty ABC · Người thực hiện Bob · Người tải lên Alice**.

Người dùng đăng nhập bằng email và mật khẩu theo luồng hiện tại. Trong **Tài liệu cá nhân**, họ ký và xác minh PDF bằng khóa cá nhân qua luồng có sẵn.

Repo đã có kiểm tra PDF, quản lý phiên bản, khóa cá nhân trong trình duyệt, chữ ký rời, CA nội bộ và nhật ký kiểm toán. Các điểm tích hợp chính là [dịch vụ tài liệu](../backend/app/services/document_service.py), [dịch vụ ký](../backend/app/services/signature_service.py), [dịch vụ xác minh](../backend/app/services/verification_service.py) và [dịch vụ kiểm toán](../backend/app/services/audit_service.py).

## Phân quyền trong nhóm

| Thao tác | Thành viên | Thành viên có quyền ký | Trưởng nhóm |
| --- | --- | --- | --- |
| Xem, tải xuống và xác minh tài liệu nhóm | Có | Có | Có |
| Tạo thư mục con, tải PDF lên nhóm (không cần khóa cá nhân) | Có | Có | Có |
| Ký đại diện nhóm bằng khóa & chứng thư của nhóm | — | Có | Có (tự động cấp khi tạo nhóm) |
| Mời người, duyệt yêu cầu tham gia, quản lý thành viên và quyền ký | — | — | Có |
| Xóa nhóm, thư mục con hoặc tài liệu | Không (Bất biến) | Không (Bất biến) | Không (Bất biến) |

- Người tạo nhóm trở thành trưởng nhóm, được tự động cấp quyền ký và hệ thống cấp ngay cặp khóa RSA-3072 + chứng thư X.509 cho nhóm khi tạo nhóm (nếu PKI được bật).
- Quyền ký được cấp theo từng nhóm. Nhóm, thư mục và tài liệu nhóm là bất biến hoàn toàn (cấm xóa cả trên API lẫn trigger SQLite).
- Backend kiểm tra tư cách thành viên và phạm vi nhóm cho từng thao tác, kể cả khi người dùng gọi API bằng ID tài liệu, phiên bản hoặc thư mục. Các thư mục cha và con phải thuộc cùng nhóm.
- Khi thành viên rời nhóm hoặc bị loại, quyền truy cập và quyền ký của họ chấm dứt. Bằng chứng và lịch sử ký đã lưu vẫn có thể được xác minh.

## Luồng nghiệp vụ

### Tải PDF lên nhóm

1. Thành viên chọn thư mục và tải PDF trực tiếp lên nhóm (`POST /api/v1/groups/{group_id}/folders/{folder_id}/documents` hoặc `.../versions`), không cần khóa cá nhân trong trình duyệt.
2. Backend kiểm tra tệp PDF, tính SHA-256, lưu tệp và tạo phiên bản ở trạng thái `READY_TO_SIGN` kèm thông tin `uploaded_by`.

Bản nháp nhóm cũ từ trước bước 2 nằm trong `GET /api/v1/groups/{group_id}/legacy-uploads` của người tải. Họ có thể lấy PDF qua `GET /api/v1/groups/{group_id}/legacy-uploads/{version_id}/download` rồi đưa tệp vào luồng ký. Danh sách tài liệu chính thức của nhóm hiển thị các phiên bản từ `READY_TO_SIGN` trở đi.

### Ký đại diện nhóm

1. Người được cấp quyền mở phiên bản PDF trong nhóm, xem trước bản PDF để kiểm tra SHA-256, đánh dấu đồng ý và xác nhận **Ký đại diện [tên nhóm]** (`POST /api/v1/groups/{group_id}/documents/{document_id}/versions/{version_id}/sign`).
2. Backend kiểm tra quyền ký đang có hiệu lực (`GroupSigningGrant`), trạng thái phiên bản (`READY_TO_SIGN`), toàn vẹn PDF và chứng thư nhóm.
3. Dịch vụ ký giải mã khóa riêng của nhóm trong bộ nhớ (`GROUP_SIGNING_KEY_SECRET`), ký manifest `DOCSIGN_GROUP_SIGNATURE_V2` gắn với định danh nhóm, chứng thư nhóm (`SAN https://docsign.invalid/groups/{group_id}`), phiên bản PDF, SHA-256, người thực hiện, người tải lên và thời điểm ký (có tùy chọn RFC 3161 TSA).
4. Hệ thống lưu chữ ký nhóm, chuyển phiên bản sang `SIGNED` và ghi nhật ký kiểm toán. Gói bằng chứng xuất ra theo định dạng `DETACHED_GROUP_JCS_V2` (và vẫn hỗ trợ xác minh gói `DETACHED_GROUP_JCS_V1` cũ).

| Thao tác | API |
| --- | --- |
| Xem và tải chứng thư số của nhóm | `GET /api/v1/groups/{group_id}/credential`, `/credential/download` |
| Kiểm tra quyền ký của tài khoản hiện tại | `GET /api/v1/groups/{group_id}/signing-grant` |
| Tải PDF trực tiếp vào thư mục/tài liệu nhóm | `POST /api/v1/groups/{group_id}/folders/{folder_id}/documents` |
| Ký trực tiếp bằng khóa và chứng thư của nhóm | `POST /api/v1/groups/{group_id}/documents/{document_id}/versions/{version_id}/sign` |
| Xem lịch sử và chứng chỉ nhóm toàn hệ thống | `GET /api/v1/groups/{group_id}/signatures`, `/api/v1/certificates/groups`, `/api/v1/admin/pki/group-certificates` |

### Tải xuống và xác minh

Thành viên có thể tải PDF và gói chữ ký rời `.json` cùng phiên bản. Gói chứa chữ ký người tải và bổ sung chữ ký nhóm, chứng thư nhóm và bằng chứng xác nhận của người thực hiện sau khi nhóm ký. Trang xác minh nhận PDF cùng gói bằng chứng để kiểm tra SHA-256 của tệp, từng chữ ký và chuỗi tin cậy theo CA nội bộ của đồ án. Kết quả hiển thị tình trạng **Chờ ký nhóm** hoặc thông tin nhóm đã ký tương ứng với bằng chứng nhận được.

## Dữ liệu dự kiến

| Dữ liệu | Nội dung chính |
| --- | --- |
| Nhóm và thành viên | Nhóm, trưởng nhóm, trạng thái thành viên, lời mời, yêu cầu tham gia và lịch sử cấp hoặc thu hồi quyền ký |
| Thư mục và tài liệu | `group_id`, `parent_id` của thư mục, tài liệu thuộc thư mục, người tải và các phiên bản. Tài liệu cá nhân tiếp tục truy cập theo chủ sở hữu |
| Bằng chứng tải lên | Mã phiên bản, người tải, khóa cá nhân, manifest, chữ ký và thời điểm xác nhận |
| Khóa và chứng thư nhóm | Định danh nhóm, định danh khóa, tham chiếu khóa riêng trong dịch vụ ký, chứng thư và trạng thái khóa. Giữ chứng thư lịch sử để xác minh chữ ký cũ |
| Yêu cầu và chữ ký nhóm | Nonce, hạn dùng, phiên bản, nhóm, người thực hiện, bằng chứng xác nhận cá nhân, manifest nhóm, chữ ký nhóm và thời điểm ký |

Chữ ký nhóm và bằng chứng tải lên có bản ghi riêng theo phiên bản để tương thích với bảng chữ ký cá nhân hiện tại. Xóa tệp hoặc thư mục con trong nhóm dùng xóa mềm để bỏ khỏi danh sách hoạt động và giữ lịch sử. Nếu nhóm đổi tên, lịch sử hiển thị tên tại thời điểm ký cùng định danh nhóm ổn định.

## Thứ tự triển khai

| Bước | Công việc | Tiêu chí hoàn thành |
| --- | --- | --- |
| **1. Nhóm, thư mục và quyền** | Viết migration, API tạo nhóm, mời và duyệt yêu cầu tham gia, cấp và thu hồi quyền. Tạo thư mục gốc khi tạo nhóm, mở rộng truy cập tài liệu nhóm và thêm xóa mềm. | Thành viên chỉ truy cập được nhóm của mình, kể cả khi đi thẳng vào API. Chỉ trưởng nhóm xóa được tệp hoặc thư mục con. |
| **2. Ký khi tải lên** | Tái sử dụng kiểm tra PDF và WebCrypto. Thêm vùng tạm, yêu cầu ký lượt tải, xác minh và công bố phiên bản PDF. | Thành viên thường tải được PDF có chữ ký hợp lệ. Chữ ký sai, lượt tải hết hạn hoặc quyền truy cập bị thu hồi trước khi công bố đều bị từ chối. |
| **3. Ký nhóm và ghi lịch sử** | Thêm dịch vụ ký nhóm, chứng thư CA nội bộ, bằng chứng xác nhận người thực hiện, lưu chữ ký và tra cứu lịch sử. | Hai người được cấp quyền có thể ký hai tài liệu dưới cùng danh tính nhóm. Hai yêu cầu đồng thời cho cùng phiên bản chỉ tạo một chữ ký. Thu hồi quyền chặn lần ký mới và lịch sử cũ vẫn truy cập được. |
| **4. Giao diện và xác minh** | **Hoàn thành (đã nâng cấp v2).** Ký trực tiếp bằng khóa và chứng chỉ nhóm (`DETACHED_GROUP_JCS_V2`), cấp chứng thư ngay khi tạo nhóm, khóa xóa hoàn toàn (API + SQLite triggers), tích hợp chứng chỉ nhóm vào `/certificates`, `/admin/pki`, `/verify`, `/verify/certificate`, `/verify/signature` và `/admin/dashboard/stats` (giữ tương thích ngược v1). | Giao diện thể hiện được chứng chỉ nhóm, người thực hiện và người tải. Không thể xóa nhóm/thư mục/tài liệu. PDF sửa đổi, bằng chứng bị sửa hoặc chứng thư sai nhóm đều bị phát hiện. |
| **5. Kiểm thử và demo** | Chạy bộ kiểm thử backend và frontend, kiểm tra migration trên dữ liệu cũ và chuẩn bị ba tài khoản demo. | Chạy được toàn bộ kịch bản nghiệm thu, gồm tải xuống và xác minh PDF bằng gói chữ ký. |

## Kịch bản demo nghiệm thu

1. Lan tạo **Công ty ABC**, mời Alice và duyệt yêu cầu tham gia của Bob.
2. Alice tạo thư mục **Hợp đồng**, tải PDF lên và ký xác nhận lượt tải. Alice thử ký đại diện và bị từ chối.
3. Lan cấp quyền ký cho Bob. Bob ký và hệ thống hiển thị **Chữ ký của Công ty ABC · Người thực hiện Bob · Người tải lên Alice**.
4. Tải PDF và gói chữ ký, xác minh thành công rồi sửa PDF để thấy kiểm tra toàn vẹn thất bại. Script demo có thể dùng OpenSSL để kiểm tra chữ ký manifest và chuỗi chứng thư. [OpenSSL `dgst`](https://docs.openssl.org/3.5/man1/openssl-dgst/) · [OpenSSL `verify`](https://docs.openssl.org/3.5/man1/openssl-verify/)
5. Bob mở yêu cầu ký cho phiên bản mới. Lan thu hồi quyền trước khi Bob gửi và hệ thống từ chối yêu cầu. Lần ký trước vẫn hiện trong lịch sử. Bob chuyển sang **Tài liệu cá nhân**, ký một PDF bằng khóa cá nhân và xác minh thành công.

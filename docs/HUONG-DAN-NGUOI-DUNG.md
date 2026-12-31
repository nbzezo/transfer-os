# Hướng dẫn sử dụng Transfer OS (P6-7)

Transfer OS chuyển tài liệu, cài đặt Windows và ứng dụng từ máy cũ sang máy mới. Tài liệu này đi theo các màn hình; chữ
trong ngoặc kép là chữ trên nút hay trên màn hình. IT chạy bằng dòng lệnh thì xem `docs/HUONG-DAN-IT.md`.

## 1. Chuẩn bị

- Mở Transfer OS trên **cả hai máy**. Khi bắt đầu chuyển, máy cần quyền quản trị một lần.
- Chọn cách chuyển:
  - **qua mạng**: hai máy cùng mạng, hoặc nối với nhau bằng cáp;
  - **qua ổ cứng rời**: chép ra ổ ở máy cũ, rồi cắm sang máy mới.
- Máy cũ chỉ được đọc, không bị thay đổi.
- Gói chuyển được **mã hóa bằng mật khẩu** (mặc định). Ghi nhớ mật khẩu: không có cách lấy lại, quên mật khẩu là không
  mở được gói.

## 2. Máy cũ sang máy mới qua mạng

1. **Chào mừng**: máy mới chọn "Đây là máy mới"; máy cũ chọn "Đây là máy cũ".
2. **Kết nối**: máy cũ chọn máy mới trong danh sách (hoặc "Nhập địa chỉ IP"). Hai máy hiện **mã ghép đôi**; kiểm hai mã
   giống nhau rồi bấm "Khớp". Mã khác nhau nghĩa là có máy khác đang giả mạo: dừng lại.
3. **Quét** (máy cũ): chờ quét xong.
4. **Chọn** (máy cũ): chọn những gì cần chuyển, rồi "Gửi sang máy mới". Đặt mật khẩu gói (hai lần).
5. **Đang nhận** (máy mới): khi gói mã hóa đến, màn hình ghi "Đã nhận gói (đã mã hóa)". Bấm "Mở gói", nhập mật khẩu đã
   đặt ở máy cũ, rồi "Mở khóa".
6. **Chọn** (máy mới): xem lại những gì sẽ chuyển vào máy này, rồi "Tiếp tục".
7. **Kiểm tra trước**: xử lý các lỗi (cảnh báo có thể bỏ qua), rồi "Bắt đầu chuyển".
8. **Đang chuyển**, rồi **Hoàn tất**: xem "Việc cần làm tay" (những việc phần mềm không tự làm được) và đánh dấu khi
   xong; "Mở báo cáo" để xem chi tiết.

## 3. Gửi trước và bàn giao

Dùng khi máy cũ còn dùng tới hôm bàn giao: gửi phần lớn dữ liệu trước, hôm bàn giao chỉ gửi phần đã thay đổi.

1. Vài ngày trước, ở máy cũ, trong khung gửi chọn "Gửi trước (chưa bàn giao)". Máy mới nhận gói (đã mã hóa): bấm "Mở
   gói", nhập mật khẩu, rồi "Mở khóa". Máy mới **giữ lại, chưa áp**: màn hình ghi "Đã nhận bản gửi trước". Không cần mở
   ngay; gói vẫn nằm trên máy mới.
2. Hôm bàn giao, ở máy cũ chọn "Bàn giao" rồi chọn bản gửi trước dùng làm nền. Dùng **đúng mật khẩu đã đặt cho bản
   gửi trước**. Chỉ phần thay đổi được gửi.
3. Máy mới mở gói, rồi đi tiếp như mục 2.

- Qua mạng, bản gửi trước và bản bàn giao luôn được mã hóa.
- Tệp đã sửa mà vẫn giữ nguyên dung lượng và ngày sửa bị coi là chưa đổi.
- Không còn hôm bàn giao (ví dụ máy cũ hỏng): ở máy mới bấm "Áp bản này" để áp bản gửi trước. Sau khi áp, bản đó không
  dùng để bàn giao được nữa.
- Một bản gửi trước chỉ làm nền cho **một** lần bàn giao.

## 4. Qua ổ cứng rời

**Máy cũ**

1. **Chào mừng**: chọn "Dùng ổ cứng rời", rồi "Chép dữ liệu máy này ra ổ rời". Nhập hoặc chọn "Thư mục trên ổ rời"
   (ví dụ `E:\TransferOS`).
2. **Quét**, **Chọn**, rồi "Ghi ra ổ rời". Chọn "Loại gói" và đặt mật khẩu.
3. Bàn giao trên bản gửi trước đã ghi ra ổ: chọn "Bàn giao", rồi chọn "Thư mục bản gửi trước". Bản gửi trước phải được
   ghi bằng đúng mật khẩu bạn nhập, và **nên nằm ngay trong thư mục ghi gói** để máy mới tự tìm thấy.

**Máy mới**

1. **Chào mừng**: chọn "Dùng ổ cứng rời", rồi "Nhận dữ liệu từ ổ rời vào máy này". Chọn thư mục gói, rồi "Tiếp tục".
   Gói mã hóa thì nhập mật khẩu, rồi "Mở gói".
2. Gói là bản bàn giao: Transfer OS tìm bản gửi trước **cạnh gói**.
   - "Chưa thấy bản gửi trước": chép thư mục bản gửi trước vào cùng thư mục với gói, hoặc chọn "Thư mục bản gửi trước".
   - "Bản gửi trước không khớp": có thể bản gửi trước đã đặt mật khẩu khác, hoặc đã bị sửa hay thay. Chọn đúng thư mục
     bản gửi trước đi cùng gói, hoặc ghi lại gói đầy đủ ở máy cũ.
   - Mỗi lần thử lại phải **nhập lại mật khẩu**: mật khẩu không được giữ giữa hai lần mở, nên ô mật khẩu đã được xóa.
3. Đi tiếp **Chọn**, **Kiểm tra trước**, **Đang chuyển**, **Hoàn tất** như mục 2.
4. Ở **Kiểm tra trước**, nếu báo "Gói hoặc bản gửi trước trên ổ đã thay đổi sau khi mở": bấm "Mở lại gói", chọn lại thư
   mục và nhập lại mật khẩu.

## 5. Hoàn tác

Ở **Hoàn tất**, bấm "Hoàn tác lần chuyển" rồi xác nhận "Hoàn tác". Mọi tệp, cài đặt và ứng dụng vừa chuyển được gỡ khỏi
máy mới, đưa máy về như trước lúc chuyển. Nếu Transfer OS đã tạo tài khoản mới trên máy này, hồ sơ của tài khoản đó cũng
bị xóa. Máy cũ không bị ảnh hưởng.

## 6. Khi gặp lỗi

| Thông báo | Cách xử lý |
|---|---|
| Sai mật khẩu 3 lần cho một gói | Đóng rồi mở lại Transfer OS để thử tiếp. |
| "Chưa thấy bản gửi trước" / "Bản gửi trước không khớp" | Xem mục 4, máy mới. |
| "Bản gửi trước của gói này đã được áp vào máy này…" | Hoàn tác lần áp đó rồi áp lại, hoặc ghi gói đầy đủ ở máy cũ. |
| "Gói này đã làm bản gửi trước cho một gói bàn giao đã áp…" | Hoàn tác gói bàn giao đó trước. |
| Mã ghép đôi khác nhau ở hai máy | Dừng: có máy khác đang giả mạo. Hỏi IT. |
| Kiểm tra trước còn lỗi | Làm theo từng dòng lỗi, rồi "Kiểm tra lại". |

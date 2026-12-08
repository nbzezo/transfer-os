# Ứng dụng chuyển máy (máy cũ → máy mới) — Thiết kế đề xuất

> **Đã thay thế một phần**: ngôn ngữ và kiến trúc đã chốt lại là Rust + Tauri 2, xem `docs/KE-HOACH.md`. Mục 6 bên dưới (C#/.NET) không còn hiệu lực.

> Bản nháp v0.1 — 2026-12-08. Phạm vi: Windows 10/11 (máy cũ và máy mới).
> Mục tiêu: sang máy mới là dùng luôn — đủ dữ liệu, đủ ứng dụng, giữ cài đặt cũ.

---

## 1. Ý tưởng cốt lõi (để làm ít mà đủ)

1. **Một file chạy duy nhất cho cả hai máy.** Mở lên chọn vai trò "Máy cũ (gửi)" hoặc "Máy mới (nhận)". Không cần cài đặt (bản self-contained, chạy thẳng từ USB).
2. **Chỉ có 2 loại đường truyền, không phải 3:**
   - **Mạng**: LAN dây, Wi-Fi, cáp mạng nối thẳng, **cáp USB bridge / Thunderbolt / USB4** (Windows nhận các cáp này là một card mạng, nên dùng chung code LAN).
   - **File**: ổ cứng rời / USB. Máy cũ ghi "gói chuyển" ra ổ, máy mới đọc vào.
   → Cả hai dùng **cùng một định dạng gói** (manifest + các khối dữ liệu). Ổ cứng rời chỉ là "truyền mạng vào một file".
3. **Ứng dụng: ưu tiên cài lại sạch + chép dữ liệu/cài đặt**, chỉ chép nguyên khối khi không còn cách khác (lý do ở mục 4).
4. **Tái dùng công cụ có sẵn của Windows** thay vì tự viết: `winget` (cài lại app), USMT `scanstate/loadstate` (cài đặt người dùng — cần kiểm tra giấy phép phân phối lại), VSS (chép file đang bị khóa), `netsh wlan export` (Wi-Fi), `reg export/import`.

### Lưu ý quan trọng về cáp USB / Type-C
- Cáp USB-C ↔ USB-C thường hoặc A ↔ A **không** tạo kết nối giữa 2 máy tính (cáp A↔A còn có thể làm hỏng cổng).
- Cần một trong các loại:
  - **Cáp USB bridge / "data link"** (có chip ở giữa, ví dụ dòng PL27A1) — chọn loại hiện lên như card mạng.
  - **Thunderbolt 3/4 hoặc USB4 nối thẳng** — Windows tạo mạng Thunderbolt/USB4 (cần kiểm tra driver trên máy thật).
- Ứng dụng tự phát hiện card mạng loại này và ưu tiên dùng (nhanh hơn Wi-Fi).

---

## 2. Quy trình 8 bước

```
Ghép đôi → Quét → Chọn → Kiểm tra tương thích → Chụp (VSS) → Truyền → Áp dụng → Kiểm tra & Báo cáo
```

| Bước | Máy cũ | Máy mới |
|---|---|---|
| 1. Ghép đôi | Tự tìm máy trong mạng (UDP broadcast/mDNS), hiện **mã 6 số** | Nhập mã → bắt tay, mã hóa TLS |
| 2. Quét | Liệt kê user, thư mục, ứng dụng, cài đặt, dung lượng | Báo dung lượng trống, phiên bản Windows, kiến trúc CPU |
| 3. Chọn | Cây chọn: User → Thư mục / Ứng dụng (từng thư mục liên quan) / Cài đặt | — |
| 4. Tương thích | — | Đánh dấu Xanh/Vàng/Đỏ từng mục (mục 4) |
| 5. Chụp | Tạo bản chụp VSS để chép được file đang mở (Outlook PST, DB trình duyệt) | — |
| 6. Truyền | Nén, chia khối, băm SHA-256, **truyền tiếp khi đứt** | Ghi, kiểm tra băm |
| 7. Áp dụng | — | Tạo điểm khôi phục, cài app, chép dữ liệu, nhập registry, đổi đường dẫn |
| 8. Báo cáo | — | Danh sách thành công / lỗi / việc cần làm tay |

---

## 3. Những gì được chuyển

### 3.1 Người dùng & hệ điều hành
- **Hồ sơ người dùng**: Desktop, Documents, Downloads, Pictures, Videos, Music, Favorites, thư mục tự tạo trong `C:\Users\<tên>`, thư mục ngoài ổ C người dùng chọn.
- **Ánh xạ tài khoản**: user cũ → user mới (khác tên, khác SID, local ↔ Microsoft account). Tự **thay đường dẫn** `C:\Users\cu` → `C:\Users\moi` trong file cấu hình và registry đã chép.
- **Cài đặt Windows**: hình nền, theme, chế độ tối, chuột/bàn phím, vùng/ngôn ngữ/bộ gõ, múi giờ, gói điện, biến môi trường, font đã cài, file hosts.
- **Mạng**: hồ sơ Wi-Fi (kèm mật khẩu), VPN, ổ mạng đã map, máy in (driver phải cài lại), proxy.
- **Bảo mật/định danh**: chứng chỉ cá nhân (xuất PFX), khóa SSH, `.gitconfig`, Windows Credential Manager (xem giới hạn mục 4).
- **Không chuyển**: driver phần cứng, cài đặt BIOS, kích hoạt Windows, BitLocker (chỉ nhắc lưu khóa khôi phục).

### 3.2 Ứng dụng — mỗi app gồm các phần
| Phần | Ví dụ vị trí |
|---|---|
| File chương trình | `Program Files`, `Program Files (x86)`, `InstallLocation` |
| Dữ liệu chung | `C:\ProgramData\<Hãng>\<App>` |
| Dữ liệu người dùng | `%AppData%`, `%LocalAppData%`, `%UserProfile%\.<app>`, Documents\<App> |
| Registry | `HKLM\Software\<Hãng>`, `HKCU\Software\<Hãng>`, khóa Uninstall, liên kết file, COM |
| Thành phần hệ thống | Service, scheduled task, shell extension, font, VC++ runtime |

Màn hình chọn cho phép mở từng app → **tích từng thư mục / khóa registry** muốn mang sang, kèm dung lượng.

### 3.3 Ứng dụng phổ biến cần quy tắc riêng (làm sẵn)
Trình duyệt (Chrome, Edge, Firefox, Cốc Cốc), Outlook (PST/OST, chữ ký, hồ sơ), Office (mẫu, từ điển, ribbon tùy chỉnh), Zalo, Telegram, Teams, UniKey/EVKey, VS Code, Git, Notepad++, 7-Zip, Foxit/Adobe Reader, phần mềm kế toán/ngân hàng hay dùng ở VN (MISA, eTax, token chữ ký số — chỉ chuyển cấu hình, cài lại driver token).

---

## 4. Chuyển ứng dụng: chiến lược 3 tầng (phần khó nhất)

Chép nguyên `Program Files` + registry thường **chạy được một nửa**: thiếu runtime, service chưa đăng ký, giấy phép gắn phần cứng, COM/driver không có. Vì vậy:

| Tầng | Cách làm | Khi nào | Độ tin cậy |
|---|---|---|---|
| **A. Cài lại + chép cài đặt** | Máy mới cài bằng `winget` (hoặc file cài người dùng cung cấp), sau đó chép AppData + HKCU + ProgramData | App có trên winget/Store (đa số app phổ biến) | Cao |
| **B. Chép nguyên khối** | Chép file chương trình + registry HKLM/HKCU + đăng ký lại service/task/liên kết file | App không có bản cài, app nội bộ, app portable | Trung bình |
| **C. Không chuyển được, chỉ hướng dẫn** | Hiện việc cần làm tay | Driver, antivirus, VPN client, app giấy phép gắn máy | — |

**Phân loại màu tự động khi quét:**
- 🟢 Xanh: có quy tắc sẵn hoặc có trên winget.
- 🟡 Vàng: chỉ chép nguyên khối được / khác kiến trúc (x64 → ARM64) / khác bản Windows.
- 🔴 Đỏ: có driver/service kernel, antivirus, giấy phép cần hủy kích hoạt trên máy cũ trước (Adobe, AutoCAD, Office bản quyền vĩnh viễn…).

**Đoán thư mục liên quan cho app chưa có quy tắc** (heuristic): khớp `DisplayName`/`Publisher` trong khóa Uninstall với tên thư mục trong AppData/ProgramData và khóa `HKCU\Software\<Publisher>`; cho người dùng xác nhận.

**Cơ sở quy tắc app**: mỗi app một file JSON (thư mục, khóa registry, việc làm trước/sau, ghi chú giấy phép). Cập nhật được mà không build lại phần mềm.

### Giới hạn cần nói rõ với người dùng
- **Mật khẩu trình duyệt, cookie, Credential Manager** được Windows mã hóa gắn với user + máy (DPAPI, App-Bound Encryption của Chrome). Chép file sang máy mới sẽ **không giải mã được**. Cách xử lý: khuyên bật đồng bộ tài khoản trình duyệt, hoặc xuất CSV mật khẩu trên máy cũ rồi nhập lại (và xóa file ngay).
- **Ứng dụng mặc định** (mở PDF bằng gì…) bị Windows bảo vệ bằng mã băm → chỉ hướng dẫn đặt lại, hoặc dùng chính sách DISM khi IT triển khai.
- **Kích hoạt bản quyền**: không chuyển; báo danh sách app cần đăng nhập/kích hoạt lại.

---

## 5. Những đề xuất bổ sung (ngoài yêu cầu gốc)

**An toàn dữ liệu**
1. **Không bao giờ sửa máy cũ** — chỉ đọc. Máy cũ vẫn dùng được nếu chuyển hỏng.
2. **Điểm khôi phục + sao lưu file bị ghi đè** trên máy mới → nút **"Hoàn tác lần chuyển"**.
3. **Mã hóa**: kênh mạng dùng TLS + mã ghép đôi; gói trên ổ cứng rời mã hóa AES bằng mật khẩu (gói có mật khẩu Wi-Fi, khóa SSH, chứng chỉ).
4. **Kiểm tra băm từng file** sau khi chép; báo file lỗi.

**Trải nghiệm**
5. **Kiểm tra trước khi chuyển**: dung lượng trống, quyền admin, phiên bản Windows, kiến trúc CPU, pin/nguồn điện, chế độ ngủ (tự chặn ngủ khi đang chuyển).
6. **Truyền tiếp khi đứt** (resume), hiển thị tốc độ + thời gian còn lại, ước tính thời gian **trước** khi bắt đầu.
7. **Chạy thử (dry-run)**: xem trước sẽ chép gì, ghi đè gì.
8. **Bộ lọc loại trừ mặc định**: cache trình duyệt, `Temp`, `node_modules`, file `.tmp`, thùng rác, file ảnh đĩa ảo lớn (hỏi trước).
9. **Phát hiện OneDrive/Google Drive**: thư mục đã đồng bộ đám mây thì không cần chép, chỉ cần đăng nhập lại.
10. **Báo cáo cuối** (HTML/PDF): đã chuyển gì, lỗi gì, **danh sách việc cần làm tay** (đăng nhập Office, kích hoạt phần mềm, cài driver máy in, hủy kích hoạt giấy phép trên máy cũ).

**Cho bộ phận IT (nếu dùng trong công ty)**
11. **Chế độ dòng lệnh + file cấu hình** để chạy không cần người ngồi (`transfer.exe --profile ketoan.json`).
12. **Mẫu chuyển theo phòng ban** (Kế toán: MISA, eTax, token; Kỹ thuật: VS Code, Git…).
13. **Nhật ký chi tiết** để tra lỗi; xuất báo cáo cho quản lý.
14. **Xóa an toàn máy cũ** sau khi xác nhận (tùy chọn, có xác nhận 2 lần) — hữu ích khi thanh lý máy.

---

## 6. Kiến trúc kỹ thuật

```
┌──────────────── transfer.exe (một file, chạy cả 2 vai) ────────────────┐
│ Giao diện (WPF)      │  CLI                                            │
├──────────────────────┴─────────────────────────────────────────────────┤
│ Lõi:  Scanner  →  Planner(tương thích)  →  Packager  →  Applier        │
│        │ users, files, apps (Uninstall keys, winget list), settings    │
│ Cơ sở quy tắc app (JSON)    │   Ánh xạ đường dẫn/user   │  Hoàn tác    │
├────────────────────────────────────────────────────────────────────────┤
│ Đường truyền:  NetworkTransport (TCP+TLS)  |  FileTransport (ổ rời)    │
│ Dịch vụ Windows: VSS, Registry, winget, netsh, Service/Task, ACL       │
└────────────────────────────────────────────────────────────────────────┘
```

**Định dạng gói**: `manifest.json` (danh sách mục, băm, ACL, nguồn → đích) + các khối nén (zstd) 64 MB. Mạng và ổ rời dùng chung.

**Ngôn ngữ đề xuất: C# / .NET 8+ (WPF)**
- Gọi API Windows dễ nhất (registry, WMI, VSS qua AlphaVSS, service, ACL, mạng).
- Publish self-contained single-file → chạy thẳng trên máy cũ, không cần cài .NET.
- Hạn chế: .NET 8 không chạy trên Windows 7/8.1. Nếu cần hỗ trợ máy cũ Win7 → phải dùng .NET Framework 4.8 cho phần "máy cũ" hoặc viết native.
- Phương án khác: Rust + Tauri (file nhỏ, nhanh) nhưng gọi API Windows tốn công hơn.

**Quyền**: cần chạy quyền Administrator trên cả 2 máy (đọc profile user khác, VSS, HKLM, cài app). Tự thêm luật tường lửa cho cổng truyền khi chạy, gỡ khi xong.

---

## 7. Lộ trình làm theo giai đoạn

| Giai đoạn | Nội dung | Kết quả dùng được |
|---|---|---|
| **1 — MVP** | Ghép đôi LAN, truyền tiếp khi đứt, ổ cứng rời, chuyển **thư mục người dùng** + ánh xạ user, Wi-Fi, hình nền, ổ mạng, máy in; danh sách app → **cài lại bằng winget**; báo cáo | Đã thay được 70–80% công chuyển máy thủ công |
| **2 — Ứng dụng** | Quy tắc cho ~30 app phổ biến (tầng A), Outlook, trình duyệt, VSS, phân loại màu, chọn từng thư mục app | "Dùng luôn" với app phổ biến |
| **3 — Nâng cao** | Chép nguyên khối (tầng B) + service/task/COM, hoàn tác, mã hóa gói, cáp USB bridge/Thunderbolt, CLI + mẫu phòng ban | Dùng cho IT công ty |

---

## 8. Cần anh/chị quyết định

1. **Ngôn ngữ**: C#/.NET (đề xuất) hay khác?
2. **Máy cũ có Windows 7/8.1 không?** (ảnh hưởng chọn nền tảng)
3. **Có cần macOS / Linux không?** (đề xuất: không — chỉ Windows để làm chắc trước)
4. **Dùng nội bộ công ty hay bán ra ngoài?** (bán ra ngoài thì USMT/winget cần xem giấy phép kỹ; dùng nội bộ thì đơn giản hơn)
5. **Bắt đầu từ giai đoạn 1** như trên?

# Tồn đọng: việc cần thử trên máy thật

Đang chỉ hỗ trợ Windows 11; mọi việc dưới đây chạy trên Win11. Việc không làm được trong phiên agent (cần 2 máy, VM, ISO, quyền admin hoặc mắt người). Chạy xong thì điền cột "Kết quả". Chi tiết lệnh nằm trong ADR ghi ở từng dòng.

## Phase 0

| # | Việc | Cần gì | Tiêu chí đạt | Chi tiết | Kết quả (ngày, đạt/không) |
|---|---|---|---|---|---|
| T0-1 | Đo truyền qua LAN 1 GbE giữa 2 máy thật, ngắt mạng giữa chừng rồi chạy lại | 2 máy, dây mạng 1 GbE | ≥ 90 MB/s; chạy lại chỉ gửi phần thiếu | ADR 0004, mục "Đo trên 1 GbE thật" | |
| T0-3 | Thử bấm **No** ở hộp thoại UAC khi front gọi agent | Máy bất kỳ, console không phải admin | front báo lỗi tiếng Việt, thoát gọn, không treo | ADR 0003 | |
| T0-4 | UAC "over-the-shoulder": user thường, admin khác nhập mật khẩu | Máy có 2 tài khoản | front ↔ agent `ping` được | ADR 0003, mục review | |
| T0-6 | Duyệt giao diện 8 màn hình mockup | Mắt anh | Duyệt hoặc ghi chỗ cần sửa | `apps/gui/docs/screenshots/` | |
| T0-7 | Dựng testlab: `New-Lab.ps1`, checkpoint, `Restore-Lab.ps1`, seed → verify | Hyper-V, ISO Win11 24H2 (dùng cho cả hai VM), admin | Dựng lại < 15 phút; seed rồi verify ngay trên TOS-SRC ĐẠT; verify trên TOS-DST chưa chuyển gì phải báo thiếu | `testlab/README.md` | |
| T0-8 | Chạy `testlab/Test-Scripts.ps1` trong VM (không chạy trên máy thật: ghi HKCU) | VM bất kỳ | ĐẠT | `testlab/README.md` | |

## Hoãn tới khi bổ sung Windows 10 (P6-8)

- T0-2: chạy `vss-spike.exe selftest` trên Win10 22H2 (COM và WMI đều ĐẠT, không sót shadow; ADR 0002).
- T0-5: chụp cửa sổ GUI thật trên Win10 (Acrylic, và khi tắt hiệu ứng trong suốt; ADR 0005).
- Testlab nguồn Win10: `New-Lab.ps1 -Win10Iso <iso> -Win11Iso <iso>`, rồi E2E Win10→Win11.

## Việc kỹ thuật còn mở từ review Phase 0 (agent làm được, chưa xếp lịch)

- CI chưa chạy `spikes/` và `apps/gui` (làn Q): thêm job `cargo test --manifest-path spikes/...` và `npm ci && npm run build` + `cargo clippy` trong `apps/gui/src-tauri`.
- Testlab: Test-Scripts kiểm đúng mục FAIL; kiểm thời gian/ACL file; verify không dừng cả lượt khi một file lỗi IO; băm ADS đọc lại từ đĩa; New-Lab tìm integration service theo GUID.
- Các mục "Từ review PR #…" trong ADR 0002–0005: làm khi chuyển spike vào crate thật (P1-3, P1-6, `tos-agent`, P3-1).

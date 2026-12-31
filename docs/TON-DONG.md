# Tồn đọng: việc cần thử trên máy thật

Đang chỉ hỗ trợ Windows 11; mọi việc dưới đây chạy trên Win11. Việc không làm được trong phiên agent (cần 2 máy, VM, ISO, quyền admin hoặc mắt người). Chạy xong thì điền cột "Kết quả". Chi tiết lệnh nằm trong ADR ghi ở từng dòng.

> Kịch bản chạy cả lượt (thứ tự theo lượt dựng máy, bước, mong đợi, nơi ghi kết quả, task mở lại khi hỏng):
> [`docs/LUOT-VM.md`](LUOT-VM.md). Các mục T-x dưới đây có trong đó; kết quả vẫn điền vào cột "Kết quả" của bảng này.
>
> Quyết định 2026-12-09: máy dev hiện không đủ tài nguyên chạy VM, nên mọi việc dưới đây gom chạy **một lượt** sau. Danh sách lượt chạy và điều kiện trước: `docs/TIEN-DO.md`, mục "Lượt chạy VM/máy thật".

## Phase 0

| # | Việc | Cần gì | Tiêu chí đạt | Chi tiết | Kết quả (ngày, đạt/không) |
|---|---|---|---|---|---|
| T0-1 | Đo truyền qua LAN 1 GbE giữa 2 máy thật, ngắt mạng giữa chừng rồi chạy lại | 2 máy, dây mạng 1 GbE | ≥ 90 MB/s; chạy lại chỉ gửi phần thiếu | ADR 0004, mục "Đo trên 1 GbE thật" | |
| T0-3 | Thử bấm **No** ở hộp thoại UAC khi front gọi agent | Máy bất kỳ, console không phải admin | front báo lỗi tiếng Việt, thoát gọn, không treo | ADR 0003 | |
| T0-4 | UAC "over-the-shoulder": user thường, admin khác nhập mật khẩu | Máy có 2 tài khoản | front ↔ agent `ping` được | ADR 0003, mục review | |
| T0-6 | Duyệt giao diện 8 màn hình mockup | Mắt anh | Duyệt hoặc ghi chỗ cần sửa | `apps/gui/docs/screenshots/` | |
| T0-7 | Dựng testlab: `New-Lab.ps1`, checkpoint, `Restore-Lab.ps1`, seed → verify | Hyper-V, ISO Win11 24H2 (dùng cho cả hai VM), admin | Dựng lại < 15 phút; seed rồi verify ngay trên TOS-SRC ĐẠT; verify trên TOS-DST chưa chuyển gì phải báo thiếu | `testlab/README.md` | |
| T0-8 | Chạy `testlab/Test-Scripts.ps1` trong VM (không chạy trên máy thật: ghi HKCU) | VM bất kỳ | ĐẠT | `testlab/README.md` | |

## Phase 1 (P1-12: E2E trên testlab, cần T0-7 xong trước)

| # | Việc | Cần gì | Tiêu chí đạt | Chi tiết | Kết quả (ngày, đạt/không) |
|---|---|---|---|---|---|
| T1-1 | E2E qua ổ rời: `export` trên TOS-SRC → `import` trên TOS-DST, cùng tên user và khác tên user (`--map olduser=newuser`) | Testlab, ổ VHDX gắn làm ổ rời | `verify-target.ps1` ĐẠT; `rollback` đưa máy đích về như cũ | `testlab/README.md`, mục E2E | |
| T1-2 | E2E qua LAN: `send`/`receive`, ngắt mạng giữa chừng rồi để tự nối lại | Testlab | Hai máy hiện cùng mã 6 số; nối lại không hỏi mã, không gửi lại khối đã có; verify ĐẠT | như trên | |
| T1-3 | Tài khoản đích chưa đăng nhập lần nào (`net user x /add`, không đăng nhập) → `import --map olduser=x` | TOS-DST | `CreateProfile` tạo `C:\Users\x`, đăng nhập `x` thấy dữ liệu | Hoàn tác **không** xóa hồ sơ này (biết trước) | |
| T1-4 | Khác SID: file sang máy mới thuộc user mới (ACL, chủ sở hữu) | TOS-DST | `icacls` file đích có SID user mới, không còn SID máy cũ | `verify-target.ps1` kiểm bằng dòng `acl` (#32): file của user cũ phải thuộc user mới; file vốn của Administrators/SYSTEM/TrustedInstaller giữ nguyên chủ | |
| T1-5 | Luật tường lửa tạm khi `receive` | TOS-DST | Có luật "Transfer OS - nhận dữ liệu" khi đang nhận, mất khi xong hoặc lỗi | | |
| T1-6 | Cáp USB bridge / Thunderbolt nối thẳng: `net::adapters()` nhận đúng loại card | 2 máy thật + cáp | Card cáp được nhận là UsbNet/Thunderbolt | `crates/tos-win/src/net.rs` (`shortcut:`); làm cùng P6-4 | |
| T1-7 | Chạy `testlab\Run-E2E.ps1` (cả nhóm Usb và Lan), chạy trên host | Testlab xong T0-7; `cargo build --release -p tos-cli` | Bảng in ĐẠT mọi bước, mã thoát 0; lưu thư mục `target\e2e\…` | `testlab/README.md`, mục "Chạy E2E P1-12" (#32) | |
| T1-8 | `New-Lab.ps1` trên host có ngôn ngữ khác tiếng Anh | Host Windows bản địa hóa | Guest Service Interface được bật (tìm theo GUID) | #32 | |

## Phase 2 (khi có chức năng tương ứng; làn Q mở rộng seed/verify)

| # | Việc | Cần gì | Tiêu chí đạt | Chi tiết | Kết quả (ngày, đạt/không) |
|---|---|---|---|---|---|
| T2-1 | E2E Wi-Fi (P2-1): seed thêm hồ sơ Wi-Fi WPA2 trên TOS-SRC | Testlab | Máy đích có hồ sơ cùng SSID và khóa (so file XML xuất ra, không đọc chữ in ra) | #18, #32 | |
| T2-2 | E2E biến môi trường (P2-4) | Testlab | Các dòng `env` của verify ĐẠT; PATH gộp, không ghi đè | | |
| T2-3 | E2E registry người dùng đã đổi đường dẫn hồ sơ | Testlab | Các dòng `registry` của verify ĐẠT (bỏ `registry` khỏi `-ExpectedFailTypes`) | | |
| T2-4 | Junction trong hồ sơ được tạo lại, không chép xuyên | Testlab | Các dòng `junction` ĐẠT | | |
| T2-5 | Các loại cài đặt P2-2..P2-13 trên testlab (kể cả hive user chưa đăng nhập, ACL `.ssh`, dò đám mây) | Testlab | Mỗi loại một mục verify, ĐẠT; hoàn tác đưa về như cũ | | |
| T2-6 | Test `#[ignore]` cần admin của `tos-win` (DeleteProfileW, Restart Manager, UAC thật của pipe...) | VM, admin | Tất cả ĐẠT | Job CI "tos-win admin tests" và PR của làn W | |

## Phase 3

| # | Việc | Cần gì | Tiêu chí đạt | Chi tiết | Kết quả (ngày, đạt/không) |
|---|---|---|---|---|---|
| T3-1 | GUI thật (P3-6) chạy trên TOS-DST: UAC một lần, tới màn Hoàn tất | Testlab | Kết quả như `Run-E2E` nhóm Lan (verify ĐẠT) | | |
| T3-2 | Kiểm tra trợ năng thủ công: bàn phím, Narrator/NVDA, High Contrast, tắt trong suốt; `tauri dev` thật (accent, trong suốt) | Máy thật, mắt người | Duyệt hoặc ghi chỗ cần sửa | Ảnh High Contrast mock ở `apps/gui/docs/screenshots/` (#37) | |

## Windows 10: ngoài phạm vi (P6-8)

Người dùng quyết 2026-12-09: chỉ tập trung Windows 11, bỏ Win10, chỉ làm khi người dùng yêu cầu sau này. Các mục dưới không tính vào P1–P6.

- T0-2: chạy `vss-spike.exe selftest` trên Win10 22H2 (COM và WMI đều ĐẠT, không sót shadow; ADR 0002).
- T0-5: chụp cửa sổ GUI thật trên Win10 (Acrylic, và khi tắt hiệu ứng trong suốt; ADR 0005).
- Testlab nguồn Win10: `New-Lab.ps1 -Win10Iso <iso> -Win11Iso <iso>`, rồi E2E Win10→Win11.

## Việc kỹ thuật còn mở từ review Phase 0 (agent làm được, chưa xếp lịch)

- CI chưa chạy `spikes/` và `apps/gui` (làn Q): thêm job `cargo test --manifest-path spikes/...` và `npm ci && npm run build` + `cargo clippy` trong `apps/gui/src-tauri`. **Xong (#32).**
- Testlab: Test-Scripts kiểm đúng mục FAIL; kiểm thời gian/ACL file; verify không dừng cả lượt khi một file lỗi IO; băm ADS đọc lại từ đĩa; New-Lab tìm integration service theo GUID. **Xong (#32).**
- Các mục "Từ review PR #…" trong ADR 0002–0005: làm khi chuyển spike vào crate thật (P1-3, P1-6, `tos-agent`, P3-1).
- ADR 0002 chưa ghi: tiến trình bị giết thì snapshot VSS (đường COM) còn tồn tại khoảng 361 giây rồi mới tự mất. **Xong (#31).**

## Việc kỹ thuật còn mở từ review P1-11 (#15, #16; agent làm được, chưa xếp lịch)

- `scan`/`export`/`send` ghi log `C:\ProgramData\TransferOS\logs\tos.log` lên máy cũ; nên ghi log vào ổ rời hoặc chỉ ra màn hình. **Xong (#33).**
- `export` chỉ chặn ổ hệ thống; Documents chuyển sang ổ D: thì gói vẫn ghi được lên ổ đang chụp VSS (làm phình vùng shadow). **Xong (#33).**
- Ctrl+C khi `receive` bỏ qua Drop của luật tường lửa: luật (mọi hồ sơ mạng) còn tới lần `receive` sau. Cần bắt Ctrl+C. **Xong (#33).**
- `receive` không kiểm chỗ trống trước khi nhận; gói nằm cùng ổ với dữ liệu chép vào nên cần gấp đôi chỗ. `incoming\<id>` không được dọn sau khi xong. **Dọn `incoming` xong (#33); kiểm chỗ trống chờ làn T (đổi hợp đồng tos-transport).**
- Lỗi đọc file trên máy cũ sau khi đã ghép đôi bị coi là mất kết nối: thử lại và đọc lại suốt 10 phút. **Xong (#33).**
- `report --package` không kiểm mã gói (chỉ đọc, không cần admin). **Xong (#33).**
- `--to` dạng IPv6 trần (`fe80::1`) bị hiểu là host:cổng. **Xong (#33).**
- Hồ sơ do `CreateProfile` tạo không vào journal nên `rollback` không xóa; đề xuất `JournalAction::ProfileCreated` + `DeleteProfileW` (cần ADR). **ADR 0009 duyệt và cài kiểu (#31, #36); DeleteProfileW (làn W) và rollback thật (làn C) đang làm.**
- Applier chưa mở từng cấp theo handle (TOCTOU, `shortcut:` trong `applier.rs`). **Hàm mở theo handle có ở #34; applier dùng chúng ở vòng làn C sau.**
- Test còn thiếu: ngắt giữa lúc đang áp rồi chạy lại; nguồn và đích khác SID (đổi SID trong ACL); từ chối mã ghép đôi. **Xong (#33).**

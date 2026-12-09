# Quy tắc ứng dụng

| File | Nội dung |
|---|---|
| `apps/<slug>.json` | Một app: thư mục, khóa registry cần mang sang, mã winget, ghi chú. Kiểu: `tos_apps::AppRule` |
| `winget-map.json` | Tên app chuẩn hóa (chữ thường) → mã winget, dùng trước khi gọi `winget search` |
| `excluded.json` | Mẫu `*` tên app bỏ qua khi quét (runtime, driver, phần mềm đi kèm máy) |
| `tools/import_win11migrator.py` | Script sinh 3 mục trên từ danh mục Win11Migrator |

## Quy ước một quy tắc

- Tên file = `slug(name)`: chữ thường, chữ số, `-`.
- `files`: bắt đầu bằng `%USERPROFILE%`, `%APPDATA%`, `%LOCALAPPDATA%`, `%PROGRAMDATA%`, `%PROGRAMFILES%` hoặc `%PROGRAMFILES(X86)%`; kết thúc bằng `\` là thư mục.
- `registry`: bắt đầu bằng `HKCU\` hoặc `HKLM\`.
- `sensitive: true`: chứa bí mật (khóa SSH, token), mặc định không tích.
- `source`: `"tos"` cho quy tắc tự viết; script nhập không bao giờ ghi đè quy tắc `"tos"`.
- **Không** đưa vào `files` các file Chromium mã hóa gắn máy: `Login Data`, `Local State`, `Cookies`, `Web Data`.

Kiểm tra: `cargo test -p tos-apps` đọc và kiểm toàn bộ thư mục này (`crates/tos-apps/tests/repo_rules.rs`).
Quy tắc tự viết (`source: "tos"`) kèm một test riêng `crates/tos-apps/tests/rule_<slug>.rs` (dấu `-` trong slug thành `_`).

## Nguồn

161 quy tắc đầu tiên, `winget-map.json` và `excluded.json` lấy từ
[Win11Migrator](https://github.com/AuthorityGate/Win11Migrator) (giấy phép MIT, commit `0b749eef0a7c`), xem `NOTICE.md`.
Bỏ 1 mục không có thư mục/registry (`Windows Credential Store`: làm bằng collector riêng ở Phase 2).

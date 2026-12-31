# Quy tắc ứng dụng

| File | Nội dung |
|---|---|
| `apps/<slug>.json` | Một app: thư mục, khóa registry cần mang sang, mã winget, ghi chú. Kiểu: `tos_apps::AppRule` |
| `winget-map.json` | Tên app chuẩn hóa (chữ thường) → mã winget, dùng trước khi gọi `winget search` |
| `excluded.json` | Mẫu `*` tên app bỏ qua khi quét (runtime, driver, phần mềm đi kèm máy) |
| `tools/import_win11migrator.py` | Script sinh 3 mục trên từ danh mục Win11Migrator |

## Quy ước một quy tắc

- Tên file = `slug(name)`: chữ thường, chữ số, `-`.
- `display_match`: mẫu khớp **toàn bộ** `DisplayName` trong khóa Uninstall, `*` = chuỗi bất kỳ (ký tự đại diện duy nhất),
  không phân biệt hoa thường (cả chữ có dấu). Mỗi mẫu phải có chữ ngoài `*`. Nhiều quy tắc cùng khớp một app thì
  chọn mẫu cụ thể nhất: nhiều ký tự ngoài `*` nhất, rồi ít `*` nhất, hòa thì theo tên quy tắc. Tránh mẫu ngắn
  như `*Go*`, `*Box*`: chúng khớp cả tên app khác (`Google`, `Dropbox`).
- `always: true`: không gắn với app nào (khóa SSH, phông chữ), không cần `display_match`.
- `files`: bắt đầu bằng `%USERPROFILE%`, `%APPDATA%`, `%LOCALAPPDATA%`, `%PROGRAMDATA%`, `%PROGRAMFILES%` hoặc `%PROGRAMFILES(X86)%`
  (đúng chữ hoa); kết thúc bằng `\` là thư mục. Không được là cả thư mục của biến, không `..`, ký tự cấm, tên thiết bị.
  Mục nằm trong một thư mục khác của cùng quy tắc được gộp.
- `exclude`: đường dẫn bỏ qua khi chép `files` (cache, log, bộ nhớ đệm GPU), viết cùng kiểu biến như `files`.
  Mỗi mục phải nằm bên trong một thư mục của `files`; khi so, `%APPDATA%` được hiểu là `%USERPROFILE%\AppData\Roaming`
  và `%LOCALAPPDATA%` là `%USERPROFILE%\AppData\Local`. Bỏ qua cả chính mục đó lẫn mọi thứ bên trong.
- `registry`: bắt đầu bằng `HKCU\` (mỗi user nguồn một khóa) hoặc `HKLM\`. `HKLM\SOFTWARE\WOW6432Node\X` là khóa `SOFTWARE\X`
  ở nhánh 32-bit. `*` trong khóa là tên khóa thật (`Classes\*`).
- `sensitive: true`: chứa bí mật (khóa SSH, token), mặc định không tích.
- Mỗi quy tắc thuộc đúng một nhóm trong bảng `GROUPS` của `crates/tos-apps/tests/repo_rules_secrets.rs`; thêm quy
  tắc mới phải thêm dòng vào bảng, đổi nhóm phải ghi lý do trong mô tả PR:
  - **A** (bí mật mang đi được, của người dùng: khóa SSH, `.aws`, `.kube`, `.npmrc`, phiên FileZilla/WinSCP/PuTTY):
    `sensitive: true`, chỉ đúng file cần.
  - **B** (phiên, token đăng nhập lại được qua máy chủ: Slack, Teams, Dropbox, VPN...): không chép phiên, token,
    cookie, bộ đệm; chỉ file cụ thể chắc chắn không có bí mật, không chắc thì `files` rỗng và hướng dẫn trong `post`.
    Thư mục hay khóa registry phải nằm trong danh sách duyệt `SAFE_DIRS`/`SAFE_KEYS` kèm lý do.
  - Ở mọi nhóm, file nằm dưới thư mục hồ sơ ứng dụng cũ (`SESSION_DIRS`: hồ sơ Electron, bộ đệm token) cũng phải có
    trong `SAFE_DIRS` kèm lý do; thư mục nhóm A phải có trong `PORTABLE_DIRS`.
  - **C** (bí mật gắn máy hoặc kho mật khẩu của app: SSMS, Thunderbird, KeePass khóa tài khoản Windows): không chép,
    `post` hướng dẫn cách chính thức (xuất/nhập).
  - **Tự chạy** (`Autorun`: lối tắt Startup, khóa `Run`, hồ sơ PowerShell): không phải bí mật nhưng chép sang là chạy
    mã của máy cũ; `sensitive: true` (mặc định không tích) và `notes` cảnh báo.
  - Còn lại: quy tắc thường.
- `stop_processes`: tên file exe (không đường dẫn) phải đóng trên máy đích trước khi chép cài đặt (trình cài hay tự mở app),
  ví dụ `["Zalo.exe"]`. Mỗi tên 1–64 ký tự, đuôi `.exe`, không `\ / : * ? " < > |`, không trùng; tối đa 8 tên.
  Không được là tiến trình hệ thống (`explorer.exe`, `svchost.exe`... xem `tos_apps::rules::SYSTEM_PROCESSES`).
- `notes`: ghi chú chung cho người dùng (tiếng Việt).
- `license`: một câu về bản quyền/kích hoạt (tiếng Việt), GUI hiện riêng, ví dụ "Cần nhập lại khóa bản quyền trên máy mới.".
- `post`: việc người dùng làm tay sau khi chuyển (tiếng Việt), ví dụ "Đăng nhập lại Zalo bằng mã QR.".
- Quy tắc **chỉ hướng dẫn**: không có `files` lẫn `registry` (khóa bí mật nằm trong token, dữ liệu nằm trong CSDL của app
  và phải chuyển bằng chức năng sao lưu của chính app). Khi đó bắt buộc có `post`; GUI hiện `notes`/`post`/`license`.
- `notes`, `post`: tối đa 8 câu; mỗi câu của `notes`, `post`, `license` có chữ, tối đa 500 ký tự.
- `source`: `"tos"` cho quy tắc tự viết; script nhập không bao giờ ghi đè quy tắc `"tos"`.
- **Không** đưa vào `files` mật khẩu, cookie, phiên, dữ liệu tự điền và khóa của chúng (`tos_apps::browser::NEVER_COPY`:
  `Login Data`, `Local State`, `Cookies`, `Web Data`, `key4.db`, `logins.json`...). Quy tắc trình duyệt (P4-8) chỉ liệt kê
  file trong `CHROMIUM_FILES` của hồ sơ `Default` (Opera: `Opera Stable`), không thư mục; Firefox là quy tắc chỉ hướng dẫn,
  hồ sơ Firefox và danh sách tiện ích do `tos_apps::browser` giải. `crates/tos-apps/tests/browser.rs` kiểm điều này.
- Trường lạ bị từ chối; trường mới đều có mặc định nên file cũ vẫn hợp lệ.

Engine (`tos_apps::rules`): `RuleSet::load` đọc thư mục, `match_app(tên hiển thị)` chọn quy tắc, `by_name` tra theo `name`,
`always_rules()` liệt kê quy tắc `always`; `AppRule::resolve(users, known_folders)` giải `files`/`exclude`/`registry` thành
`LogicalPath` và khóa theo từng user nguồn. Không đọc đĩa hay registry của máy.

Kiểm tra: `cargo test -p tos-apps` đọc và kiểm toàn bộ thư mục này (`crates/tos-apps/tests/repo_rules.rs`).
Quy tắc tự viết (`source: "tos"`) kèm một test riêng `crates/tos-apps/tests/rule_<slug>.rs` (dấu `-` trong slug thành `_`),
chép theo mẫu `crates/tos-apps/tests/rule_winrar.rs`: file đọc được và hợp lệ; khớp tên hiển thị thật của app; không khớp
tên app khác gần giống; giải ra đúng `LogicalPath` và khóa cho một user giả.

## Nguồn

161 quy tắc đầu tiên, `winget-map.json` và `excluded.json` lấy từ
[Win11Migrator](https://github.com/AuthorityGate/Win11Migrator) (giấy phép MIT, commit `0b749eef0a7c`), xem `NOTICE.md`.
Bỏ 1 mục không có thư mục/registry (`Windows Credential Store`: làm bằng collector riêng ở Phase 2).
Đã bỏ quy tắc nhập `Windows Credential Manager` (chép blob DPAPI `%LOCALAPPDATA%\Microsoft\Credentials\` gắn máy cũ):
Credential Manager do collector P2-13 (`tos-win/src/settings/credential.rs`) chuyển qua API, chỉ mục Generic. Script
nhập bỏ `Microsoft\Credentials\`, `Microsoft\Protect\` (`DPAPI_BOUND`) nên không sinh lại quy tắc đó.

Không quy tắc nào được chạm dữ liệu đăng nhập Outlook/Office/Windows (hồ sơ Outlook, `Common\Identity`, `Licensing`,
Credentials, Protect, Vault, TokenBroker, IdentityCache, OneAuth, `.ost`, token Azure CLI, hồ sơ Teams/Skype): xem
`crates/tos-apps/tests/repo_rules_secrets.rs`. Bộ lọc của script nhập: `python -m unittest rules/tools/test_import_win11migrator.py` (CI chạy).

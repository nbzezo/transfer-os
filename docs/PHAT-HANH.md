# Phát hành bản chạy thẳng từ USB (P6-6)

Bản USB là một thư mục, không có bộ cài: `tos.exe` (giao diện), `tos-agent.exe` (phần xử lý nền, quyền admin),
`tos-cli.exe`, `README-USB.txt`, `SHA256SUMS.txt`, `LICENSE.txt`, `NOTICE.md`, `THIRD-PARTY-NOTICES.txt`,
`RUST-STD-COPYRIGHT.html` và thư mục `rules\` (bộ quy tắc ứng dụng). Chỉ x64, chỉ Windows 11.

## Build

- **Trên GitHub**: Actions > `release` > Run workflow, hoặc đẩy tag `v<phiên bản>` (phải trùng `version` trong
  `Cargo.toml` gốc và `apps/gui/src-tauri/tauri.conf.json`, workflow kiểm). Tải artifact
  `TransferOS-portable-<phiên bản>-x64[-CHUA-KY]` ở trang lần chạy, giữ 30 ngày. Workflow không chạy trên PR; job
  `workflows` của `ci.yml` chỉ parse YAML các workflow (`yq` có sẵn trên runner), kiểm mọi `uses:` của
  `release.yml` là `actions/*` ghim SHA commit, và parse `scripts/*.ps1` (có BOM UTF-8).
- **Trên máy dev**: `pwsh -File .\scripts\New-Portable.ps1` → `target\portable\TransferOS-portable\` và
  `target\portable\TransferOS-portable-<phiên bản>-x64-CHUA-KY.zip`. Cần Rust stable (MSVC) và Node 24.
  Script luôn sinh lại THIRD-PARTY-NOTICES vào `target\portable\notices`, nên cần thêm cargo-about và component
  `rust-docs` (`scripts/notices/README.md`).

## Giấy phép bên thứ ba (THIRD-PARTY-NOTICES)

Gói nào cũng phải có `THIRD-PARTY-NOTICES.txt` và `RUST-STD-COPYRIGHT.html`. `New-Portable.ps1 -Step Package` dừng,
không tạo gói, khi thiếu hai file này hoặc khi chúng không qua `scripts/Test-ThirdPartyNotices.ps1 -NoticesDir
-Exe`. Cách sinh và nội dung: `scripts/notices/README.md`.

Trong `release.yml`:

- **Job `notices`** không cầm secret. Đây là job duy nhất cài và chạy cargo-about: ghim phiên bản, `--locked`,
  không cache. Nó chạy `-AgainstToolchain` để đối chiếu với toolchain của chính nó, đẩy artifact
  `third-party-notices`, và xuất qua `outputs` hash của `SHA256SUMS.txt`, image runner và phiên bản Rust.
- **Job `portable`** cầm secret ký, chạy sau `notices`.
  - Không cài, không chạy cargo-about, không khôi phục cache nào.
  - Cài đúng phiên bản Rust của job `notices` (`RUSTUP_TOOLCHAIN`).
  - Tải artifact của cùng lần chạy, so hash `SHA256SUMS.txt` và image runner với outputs của `notices`.
  - Chạy `Test-ThirdPartyNotices.ps1 -NoticesDir -Exe` (chỉ đọc, với 3 exe vừa build) **trước khi ký**.
  - Bước Package kiểm lại lần nữa rồi chép notices vào gói.
- **Ràng buộc cùng image runner.** Job build exe và job `notices` phải chạy cùng image (`windows-latest` tại cùng
  thời điểm). `-Exe` so major.minor của linker trong header PE của exe với phiên bản MSVC ghi trong notices, nên hai
  image có MSVC khác nhau thì đỏ (ví dụ CI có lúc là 14.52 trong khi máy dev là 14.51). Nếu GitHub đổi image giữa
  hai job, chạy lại workflow.

Script kiểm mỗi exe chỉ nạp DLL có trong `System32` (đọc bảng import của file PE): không cần VC++
Redistributable, không cần `WebView2Loader.dll`. `tos-cli`/`tos-agent` build với `+crt-static` chỉ trong lần build
này (biến `CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS` và `--target`), nên `.cargo/config.toml` không đổi và build
dev/test không bị build lại. `tos.exe` được tauri-build link vcruntime tĩnh sẵn (`build.windows.staticVCRuntime`).

`rules\` trong gói: `rules\apps\*.json`, `excluded.json`, `winget-map.json` chép từ `rules/` của repo ở bước Build.
`tos-agent`/`tos-cli` đọc thư mục `rules` cạnh exe khi quét app ở máy nguồn (P5-1b); thiếu hay hỏng thì chỉ cảnh báo
và bỏ qua mọi app, nên bước Package dừng khi `rules\` trong gói lệch `rules/` của repo (thiếu, thừa hay khác hash một
file); cấu trúc quy tắc của repo do test `tos-apps` (`repo_rules.rs`) kiểm. `runtimes.json` nhúng
sẵn trong exe, `tools/` là script sinh: không chép. `SHA256SUMS.txt` có từng file trong `rules\`.

## Ký số

**Hiện chưa có chứng chỉ.** Dự án không tự tạo, không mua chứng chỉ và không nhúng bí mật nào vào repo; bước ký
trong `release.yml` để sẵn và tự bỏ qua cho tới khi người dùng có chứng chỉ và IT thêm secret (mục "Việc chờ
người / máy thật"). Mọi bản build tới lúc đó đều "CHƯA KÝ".

Workflow chỉ ký khi repo có **cả hai** secret dưới đây; thiếu một trong hai thì bỏ qua bước ký, tên artifact có
`-CHUA-KY` và `README-USB.txt` ghi "BẢN CHƯA KÝ SỐ". Khi có chứng chỉ, workflow ký cả 3 exe bằng
`signtool sign /fd sha256 /tr <máy chủ RFC 3161> /td sha256`, rồi `signtool verify /pa` (chỉ xét mã thoát), rồi đối
chiếu `Get-AuthenticodeSignature` phải là `Valid`.

IT thêm ở Settings > Secrets and variables > Actions (người có quyền admin repo):

| Tên | Loại | Giá trị |
|---|---|---|
| `TOS_SIGN_PFX_BASE64` | Secret | File `.pfx` (chứng chỉ code signing kèm khóa riêng) mã hóa base64: `[Convert]::ToBase64String([IO.File]::ReadAllBytes('cert.pfx'))` |
| `TOS_SIGN_PFX_PASSWORD` | Secret | Mật khẩu của file `.pfx` |
| `TOS_SIGN_TIMESTAMP_URL` | Variable (không bắt buộc) | Máy chủ đóng dấu thời gian RFC 3161 của nhà cung cấp chứng chỉ; mặc định `http://timestamp.digicert.com` |

- Không đưa file `.pfx`, mật khẩu hay base64 của nó vào repo, issue, log hay tin nhắn. Mã hóa base64 trên máy của IT
  rồi dán thẳng vào ô secret, xóa file tạm sau đó.
- Trong workflow: PFX giải mã vào `RUNNER_TEMP`, nạp vào kho chứng chỉ của user chạy job (signtool chọn theo
  thumbprint, mật khẩu không nằm trên dòng lệnh), rồi xóa cả file lẫn chứng chỉ trong kho sau bước, kể cả khi lỗi.
- Job ký chỉ dùng action của GitHub (`actions/*`) ghim theo SHA commit, không action bên thứ ba, không cache;
  checkout không giữ token (`persist-credentials: false`). Khi nâng phiên bản action, ghim SHA mới (lấy bằng
  `git ls-remote https://github.com/actions/<tên> refs/tags/<tag>`), job `workflows` của `ci.yml` chặn `@tag`.
- Chỉ chạy trên runner GitHub-hosted (VM bỏ sau mỗi job). Không chuyển job này sang self-hosted runner: khóa riêng
  nạp với `PersistKeySet` còn nằm trong hồ sơ user của runner sau khi gỡ chứng chỉ khỏi kho.
- Từ 2023 khóa riêng của chứng chỉ code signing (OV/EV) phải nằm trong thiết bị phần cứng (token, HSM), nên nhiều
  nhà cung cấp không còn cấp file `.pfx`. Khi đó dùng một trong hai cách, cần sửa bước ký của `release.yml`:
  - **Azure Trusted Signing** (Microsoft): action `azure/trusted-signing-action`, đăng nhập Azure bằng OIDC
    (`permissions: id-token: write`), không có khóa trong GitHub.
  - HSM trên cloud của nhà cung cấp (DigiCert KeyLocker, SSL.com eSigner...): công cụ ký riêng của họ.

## Kiểm WebView2 lúc mở

`tos.exe` hỏi WebView2 loader phiên bản runtime trước khi tạo cửa sổ (`apps/gui/src-tauri/src/webview2.rs`). Không
có runtime (hoặc trả `0.0.0.0`, chuỗi rỗng, sai dạng) thì hiện hộp thoại tiếng Việt chỉ tới trang tải chính thức
của Microsoft, nút "Mở trang tải về" mở trình duyệt, rồi thoát với mã 3. Việc hỏi phiên bản không ghi gì lên máy.

## Việc chờ người / máy thật

- **Mua chứng chỉ code signing** (OV hoặc EV) hoặc đăng ký Azure Trusted Signing, rồi IT thêm secret như trên.
  Chưa có thì mọi bản đều "CHƯA KÝ".
- **Thử Defender/SmartScreen trên máy thật** (Win11 sạch, có mạng): bản chưa ký và bản đã ký, chạy từ USB; ghi lại
  cảnh báo nào hiện, Defender có chặn hay xóa `tos-agent.exe` không. SmartScreen dựa vào uy tín tải về, nên bản ký
  OV mới vẫn có thể bị cảnh báo một thời gian.
- **Thử chạy từ USB thật**: ổ FAT32 và exFAT, ổ bị khóa ghi; UAC mở `tos-agent.exe` từ ổ USB; rút USB giữa chừng.
- **Thử thiếu WebView2**: trên VM gỡ WebView2 Runtime, mở `tos.exe` phải hiện hộp thoại và thoát mã 3.
- Gom các việc trên vào một lượt VM/máy thật.

## Câu hỏi thiết kế chờ lead quyết

- **WebView2 ghi lên máy cũ.** Tauri luôn đặt thư mục dữ liệu WebView2 ở `%LOCALAPPDATA%\com.transferos.gui`
  (tự tạo nếu chưa có), WebView2 ghi `EBWebView\` vào đó. Chạy trên máy cũ là ghi lên máy nguồn. Phương án:
  (a) chấp nhận, ghi vào ADR là ngoại lệ "dữ liệu làm việc của chính Transfer OS", có thể xóa khi thoát;
  (b) đặt `data_directory` vào thư mục tạm, xóa khi thoát (vẫn ghi, nhưng không để lại);
  (c) đặt trên USB cạnh exe, quay về (a)/(b) khi USB chỉ đọc; cần thử WebView2 trên FAT32/exFAT.
  Đổi (b)/(c) là sửa `apps/gui/src-tauri` (tạo cửa sổ bằng `WebviewWindowBuilder` thay vì từ `tauri.conf.json`).
- **`tos-agent` ghi `%ProgramData%\TransferOS` trên cả máy nguồn.** Ngoài journal, báo cáo, gói nhận về (máy đích),
  từ ADR 0010 mục 6 (#67) agent mở `%ProgramData%\TransferOS\staging` ngay lúc khởi động trên mọi máy, kể cả máy
  nguồn, và dọn run cũ ở đó. `README-USB.txt` đã ghi đúng hai thư mục này. Cần lead chọn: ghi vào ADR là ngoại lệ
  "thư mục làm việc của chính Transfer OS", hay chỉ mở staging khi máy đóng vai máy đích (sửa `tos-agent`, làn C).
- **Một file chạy hay một thư mục**: `docs/THIET-KE.md` ghi "một file chạy duy nhất", gói hiện có 3 exe vì agent phải
  là tiến trình admin riêng, cùng thư mục với `tos.exe` (ADR 0003).

# THIRD-PARTY-NOTICES

`scripts/New-ThirdPartyNotices.ps1` sinh vào `target/notices/`:
- `THIRD-PARTY-NOTICES.txt`;
- `RUST-STD-COPYRIGHT.html` đi kèm;
- bản tóm tắt `third-party-notices.json`;
- `SHA256SUMS.txt` của ba file trên. File này kê giấy phép của mọi thành
phần bên thứ ba nằm trong `tos.exe`, `tos-agent.exe` và `tos-cli.exe`. `scripts/Test-ThirdPartyNotices.ps1` tự kiểm.
Job `notices` trong `.github/workflows/ci.yml` chạy cả hai và đính file vào artifact `third-party-notices`.
Cách đưa file vào gói USB xem mục "Trong gói phát hành" bên dưới và `docs/PHAT-HANH.md`.

```powershell
rustup component add rust-docs
cargo install cargo-about --version =0.9.3 --locked --features cli
cd apps/gui; npm ci; cd ../..
pwsh -File scripts/New-ThirdPartyNotices.ps1
pwsh -File scripts/Test-ThirdPartyNotices.ps1 -NoticesDir target/notices -AgainstToolchain
```

Ba chế độ của `Test-ThirdPartyNotices.ps1`:
- **Không tham số.** Tự kiểm các hàm bằng dữ liệu giả, có ghi file tạm.
- **`-NoticesDir`.** Chỉ kiểm thư mục kết quả. Chỉ đọc, không ghi file, không chạy công cụ ngoài: kiểm SHA-256, nội
  dung, phiên bản thật đã ghi, kể cả MSVC (notices phải sinh trên Windows). Đây là chế độ cho job đóng gói/ký số sau
  khi nhận artifact. Thêm `-Exe a.exe,b.exe` thì phiên bản linker trong header PE của từng exe thật phải trùng
  major.minor của MSVC ghi trong notices.
- **`-AgainstToolchain`.** Đối chiếu thêm với máy đang chạy: sysroot Rust, crate webview2-com-sys trong registry,
  `WebView2Loader.dll`. Chỉ chạy ở job sinh.

## Nguồn của danh sách

| Phần | Lấy từ | Quy tắc |
|---|---|---|
| Crate Rust | `cargo about generate --frozen --fail --format json` (cấu hình `about.toml` ở gốc), cho workspace gốc và `apps/gui/src-tauri` (thêm `--features tauri/custom-protocol` như `tauri build`), đích `x86_64`/`aarch64-pc-windows-msvc`, bỏ dev-dependency | In nguyên văn mọi file `LICENSE*`/`COPYING*`/`NOTICE*`/`UNLICENSE*` ở gốc thư mục crate, kèm giấy phép nhúng mà cargo-about tìm thấy trong file khác của chính crate. Văn bản chuẩn SPDX chỉ dùng khi crate không kèm file nào, và file kết quả ghi rõ điều đó. |
| Gói npm | `vite build --sourcemap hidden` vào `target/notices/gui-dist` (không đụng `apps/gui/dist`, nên file `.map` không vào gói phát hành), với `TAURI_ENV_PLATFORM=windows` như `tauri build` | Gói nào có file trong `sources` của sourcemap thì có mặt; văn bản lấy từ file giấy phép của gói trong `node_modules`. Nguồn không thuộc `src/` hay `node_modules/` phải khớp `match` của một mục trong `native.json`, không thì lỗi. CSS có `@font-face`/`url(...)` ngoài `data:` cũng là lỗi. |
| Thành phần native | `scripts/notices/native.json`, viết tay | Mỗi mục có `name`, `version`, `source`, `license`, `reason`. Tùy chọn: `url`; `license_file` (văn bản kèm vào); `match` (nguồn ảo trong sourcemap); `version_from` (`npm:<gói>` hoặc `rustc`, ghi phiên bản thật lúc sinh); `sysroot_file` + `copy_as` (chép nguyên văn một file của toolchain Rust đi kèm). |
| Thư viện chuẩn Rust | `share/doc/rust/COPYRIGHT-library.html` của toolchain đang dùng (component `rust-docs`), chép thành `RUST-STD-COPYRIGHT.html` | cargo-about chỉ thấy crate trong `Cargo.lock`; std, core, alloc, compiler_builtins và phụ thuộc của chúng đến từ sysroot. |

Giấy phép được chấp nhận là `[licenses] allow` của `deny.toml`. MPL-2.0 chỉ cho 5 crate ngoại lệ đích danh của Tauri.
`about.toml` phải khớp `deny.toml`: script và test đối chiếu cả danh sách chung lẫn ngoại lệ theo crate, lệch thì
lỗi. Dòng bị comment không được tính. Crate MPL-2.0 có thêm link tải mã nguồn đúng phiên bản trên crates.io (MPL-2.0 mục 3.2).

## cargo-about

Lead chính duyệt sau khi tự xem (2026-12-12). Lý do: giấy phép MIT/Apache bắt buộc giữ dòng bản quyền gốc của từng
crate; `cargo metadata` không có dòng này, còn cargo-about đọc file LICENSE thật.

cargo-about chỉ là công cụ build và không vào binary. Nó chạy ở job không cầm secret, phiên bản ghim, cài bằng
`cargo install --locked`.

Đổi phiên bản thì sửa đồng thời `$CargoAboutVersion` trong `Notices.psm1`, bước cài và khóa cache trong `ci.yml`, và
lệnh trong README này. Test so `Notices.psm1` với `ci.yml`.

## Ai cập nhật `native.json`

Người đổi toolchain cập nhật mục tương ứng trong cùng PR:

- **Thư viện chuẩn Rust.** Không cần sửa tay khi lên phiên bản: phiên bản và file `COPYRIGHT-library.html` được lấy
  từ toolchain lúc sinh. Chỉ sửa mục này khi đổi cách lấy toolchain (không còn rustup hoặc `rust-docs`).
- **Phiên bản MSVC và WebView2 SDK.** Không sửa tay: script đọc lúc sinh. MSVC lấy từ
  `Microsoft.VCToolsVersion.default.txt` của bản Visual Studio mới nhất có VC.Tools (vswhere). Đây là bộ công cụ
  rustc chọn khi không có môi trường VS riêng. Ràng buộc với exe thật: `-Exe` so major.minor của linker (header PE);
  header PE không ghi số build nên chỉ so được đến đó. WebView2 SDK lấy từ
  `CORE_WEBVIEW_TARGET_PRODUCT_VERSION` trong `src/bindings.rs` của webview2-com-sys và đối chiếu `FileVersion` của
  `WebView2Loader.dll` cùng gói. Job CI chạy `windows-latest` như bản phát hành.
- **MSVC CRT.** Khi đổi cách link CRT (`+crt-static` trong `New-Portable.ps1`, `staticVCRuntime` của Tauri) hoặc
  chuyển sang toolchain khác MSVC.
- **WebView2 loader.** Khi đổi cách link loader (ví dụ chuyển sang `WebView2Loader.dll` động) hoặc khi crate đổi
  chỗ ghi phiên bản (script báo không đọc được). Lead-P6 rà mục này mỗi lần phát hành.
- **Vite.** Khi lên major của Vite, hoặc khi script báo "nguồn lạ" trong bundle (Vite/Rolldown chèn module ảo mới):
  thêm mục hoặc sửa `match`, kèm giấy phép của mã đó.

Thêm thành phần native mới (DLL, thư viện C link tĩnh không đi qua crate) cũng ghi vào đây.

## Trong gói phát hành

`release.yml` có hai job:

1. **`notices`** không cầm secret. Job này:
   - cài cargo-about (ghim, không cache);
   - sinh notices;
   - chạy `Test-ThirdPartyNotices.ps1 -AgainstToolchain`;
   - đẩy artifact `third-party-notices` (4 file);
   - xuất qua `outputs` hash của `SHA256SUMS.txt`, image runner và phiên bản Rust.
2. **`portable`** cầm secret ký số, không cài và không chạy cargo-about. Job này:
   - cài đúng phiên bản Rust của job `notices`, rồi build;
   - tải artifact của cùng lần chạy;
   - so hash `SHA256SUMS.txt` với output của job `notices`, so image runner;
   - chạy `Test-ThirdPartyNotices.ps1 -NoticesDir -Exe tos.exe,tos-agent.exe,tos-cli.exe` (chỉ đọc), rồi mới ký;
   - chạy `New-Portable.ps1 -Step Package -NoticesDir`. Bước này kiểm lại lần nữa, chép `THIRD-PARTY-NOTICES.txt`
     và `RUST-STD-COPYRIGHT.html` vào gói, rồi đưa hai file vào `SHA256SUMS.txt` của gói. Thiếu hoặc hỏng notices
     thì dừng, không tạo gói.

`scripts/Test-PortablePackage.ps1` (job `notices` của `ci.yml`) thử bước Package với gói giả. Thành công thì phải đủ
file và hash. Các ca phải bị từ chối: thiếu từng file, sửa một byte, sửa nội dung kèm tính lại hash, exe lệch linker.

Giới hạn:

- Hash qua `outputs` chỉ chứng minh artifact không bị đổi giữa hai job. Nó không chứng thực job `notices`, vì job đó
  tạo cả nội dung lẫn hash. Nội dung đúng là nhờ `-AgainstToolchain` chạy ngay trong job `notices`.
- Kiểm cùng image chỉ dựa vào biến môi trường `ImageOS`/`ImageVersion`. Phép kiểm thật là `-Exe`: so major.minor của
  linker trong header PE của exe đã build. Hai job khác image (ví dụ GitHub đổi image giữa chừng) thì đỏ; chạy lại
  workflow.

Bản MSI chưa có (`bundle.active = false` trong `tauri.conf.json`). Khi bật MSI, đưa hai file notices vào bộ cài
theo cùng cách: nhận từ artifact, kiểm `-NoticesDir -Exe`, rồi mới đóng gói. `Test-ThirdPartyNotices.ps1` (không
tham số) đỏ nếu `bundle.active = true` mà `bundle.resources` thiếu một trong hai file.

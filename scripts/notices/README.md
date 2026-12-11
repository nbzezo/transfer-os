# THIRD-PARTY-NOTICES

`scripts/New-ThirdPartyNotices.ps1` sinh `target/notices/THIRD-PARTY-NOTICES.txt` và `RUST-STD-COPYRIGHT.html` đi kèm. File này kê giấy phép của mọi thành
phần bên thứ ba nằm trong `tos.exe`, `tos-agent.exe` và `tos-cli.exe`. `scripts/Test-ThirdPartyNotices.ps1` tự kiểm.
Job `notices` trong `.github/workflows/ci.yml` chạy cả hai và đính file vào artifact `third-party-notices`. Việc đưa
file vào gói USB (release.yml, `New-Portable.ps1 -Step Package`) làm ở PR sau.

```powershell
rustup component add rust-docs
cargo install cargo-about --version =0.9.3 --locked --features cli
cd apps/gui; npm ci; cd ../..
pwsh -File scripts/New-ThirdPartyNotices.ps1
pwsh -File scripts/Test-ThirdPartyNotices.ps1 -NoticesDir target/notices
```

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
- **MSVC CRT.** Khi đổi cách link CRT (`+crt-static` trong `New-Portable.ps1`, `staticVCRuntime` của Tauri) hoặc
  chuyển sang toolchain khác MSVC.
- **WebView2 loader.** Khi `webview2-com-sys` lên phiên bản mang WebView2 SDK khác: sửa `version` và `url` theo
  `CHANGELOG.md` của crate. Lead-P6 rà mục này mỗi lần phát hành.
- **Vite.** Khi lên major của Vite, hoặc khi script báo "nguồn lạ" trong bundle (Vite/Rolldown chèn module ảo mới):
  thêm mục hoặc sửa `match`, kèm giấy phép của mã đó.

Thêm thành phần native mới (DLL, thư viện C link tĩnh không đi qua crate) cũng ghi vào đây.

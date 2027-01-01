# Kế hoạch triển khai "Transfer OS" bằng Rust — chi tiết theo phase

## Context

Cần một ứng dụng chuyển máy Windows (máy cũ → máy mới): dữ liệu người dùng, cài đặt hệ điều hành, ứng dụng kèm dữ liệu/cài đặt của nó, để sang máy mới **dùng luôn**. Đường truyền: LAN, ổ cứng rời, cáp USB/Type-C (cáp bridge/Thunderbolt/USB4 → coi là card mạng). Đã so với Win11Migrator (PowerShell, MIT): nó thiếu kết nối trực tiếp, chép nguyên ứng dụng, VSS, nguồn Win10 → quyết định **tự làm bằng Rust**, tái dùng các file danh mục JSON của Win11Migrator (giữ ghi công MIT). UI học theo ngôn ngữ thiết kế macOS mới nhất (macOS 26 "Liquid Glass") và luồng của Migration Assistant. Dự án chia phase, mỗi phase có task rõ để quản trị và để nhiều agent làm song song.

Thư mục dự án hiện chỉ có `THIET-KE.md` (bản thiết kế v0.1), chưa có git, chưa có mã.

## Quyết định mặc định (đổi được khi duyệt)

| Mục | Chọn | Lý do |
|---|---|---|
| Hệ điều hành | **Chỉ Windows 11** (x64, ARM64 chỉ cảnh báo). Windows 10 ngoài phạm vi, chỉ làm khi người dùng yêu cầu (P6-8) | Chỉ tập trung Win11 (quyết định 2026-12-08, xác nhận 2026-12-09: bỏ Win10, làm sau nếu cần); Rust và WebView2 không hỗ trợ ổn Win7/8.1 |
| Lõi | Rust stable, workspace nhiều crate | Mỗi crate = 1 làn việc song song, không đụng file nhau |
| API Windows | Hỗn hợp: crate Rust + công cụ dòng lệnh có sẵn của Windows; helper C# chỉ khi spike Rust thất bại | Làm ít mã nhất cho từng phần (mục "Chiến lược gọi API Windows") |
| Giao diện | **Tauri 2** + React + TypeScript + Vite | React là thứ agent/người dễ viết nhất; Tauri cho exe nhỏ |
| Kiểu chạy | GUI chạy quyền user thường + **agent nền chạy quyền admin** nói chuyện qua named pipe | Một số việc phải làm trong ngữ cảnh user (mục Phụ lục A.10) |
| Kết nối | TCP + TLS tự ký mỗi phiên, **hai màn hình hiện cùng mã 6 số** để người dùng đối chiếu (giống Migration Assistant) | Chống giả mạo mà không cần mật khẩu |
| Tên tạm | `tos` (Transfer OS); exe: `tos.exe` (GUI), `tos-agent.exe`, `tos-cli.exe` | |

## Kiến trúc & cấu trúc thư mục

```
transfer-os/
  Cargo.toml                 workspace
  crates/
    tos-model/      kiểu dữ liệu chung: Manifest, Item, AppRecord, Plan, Report (serde + schemars → JSON Schema)
    tos-core/       Scanner → Planner → Packager → Applier → Verifier; journal hoàn tác; ánh xạ user/đường dẫn
    tos-win/        lớp bọc API Windows (VSS, registry, ACL, profile, service, task, Wi-Fi, máy in, cert, ...)
    tos-transport/  trait Transport; NetTransport (tokio+rustls+mdns), FileTransport (ổ rời); resume
    tos-package/    định dạng gói: manifest.json + chunks/*.zst + index; băm blake3
    tos-apps/       quét ứng dụng, phân loại Xanh/Vàng/Đỏ, engine quy tắc, cài winget, chép nguyên khối
    tos-ipc/        giao thức JSON-RPC qua named pipe giữa GUI/CLI và agent
    tos-agent/      tiến trình admin: chạy core, nghe mạng, báo tiến độ
    tos-cli/        dòng lệnh (clap) — có trước GUI
  apps/gui/         Tauri 2 (src-tauri: lệnh mỏng gọi tos-ipc; src: React)
  rules/apps/*.json cơ sở quy tắc ứng dụng (mỗi app 1 file)
  rules/excluded.json, rules/winget-map.json  (khởi tạo từ Win11Migrator)
  testlab/          script dựng VM Hyper-V, sinh dữ liệu mẫu, kiểm tra sau chuyển
  docs/             THIET-KE.md, KE-HOACH.md, API-WINDOWS.md, adr/
```

**Crate bên ngoài dự kiến**: `windows` (windows-rs, Microsoft), `winreg`, `wmi`, `windows-service`, `tokio`, `tokio-rustls`, `rcgen`, `mdns-sd`, `zstd`, `blake3`, `serde`/`serde_json`, `schemars`, `clap`, `tracing`, `thiserror`/`anyhow`, `tauri` 2, `tauri-specta` (sinh kiểu TS từ Rust → hợp đồng GUI–lõi không lệch), `window-vibrancy` (Mica/Acrylic). Kiểm thử: `cargo-nextest`, `insta` (snapshot manifest), `proptest` (đổi đường dẫn), Playwright cho GUI với IPC giả.

**Định dạng gói** (dùng chung cho mạng và ổ rời): `manifest.json` (máy nguồn, user, danh sách mục, ACL, băm, nguồn→đích) + `chunks/NNNNNN.zst` (file nhỏ gộp chung, file lớn chia khối 64 MB) + `index.json` (vị trí từng file trong khối). Bên nhận ghi `received.jsonl` các khối đã kiểm băm → đứt mạng thì chạy lại chỉ gửi phần thiếu.

**Luồng**: Ghép đôi → Quét → Chọn → Kiểm tra trước → Chụp VSS → Truyền → Áp dụng (có journal) → Kiểm tra băm & báo cáo → (tùy chọn) Hoàn tác.

## Chiến lược gọi API Windows: hỗn hợp, chọn cách rẻ nhất cho từng phần

Không bắt buộc 100% Rust. Lưu ý: crate `windows` **không viết lại** gì cả, nó chỉ gọi thẳng các DLL của Windows (`vssapi.dll`, `advapi32.dll`...). Khó ở chỗ cú pháp COM/`unsafe` dài dòng, không phải thiếu tính năng. Có 3 cách gọi, chọn theo từng phần:

1. **Crate Rust có sẵn** (gọi DLL Windows): nhanh, kiểm soát lỗi và tiến độ tốt.
2. **Công cụ dòng lệnh có sẵn của Windows** (`winget`, `schtasks`, `netsh`, `powercfg`, `icacls`...): ít mã nhất, Microsoft đã kiểm thử. Nhưng: **chữ trong kết quả bị dịch theo ngôn ngữ Windows** (máy tiếng Việt khác máy tiếng Anh) → chỉ dùng **mã thoát + file XML/JSON xuất ra**, không đọc chữ in ra màn hình. Một số lệnh (`vssadmin`, `wmic shadowcopy`, `reg save HKLM`) là dấu hiệu ransomware quen thuộc → Defender/EDR dễ báo động; `wmic` đã bị gỡ mặc định trên Win11 mới.
3. **Helper C# nhỏ** (exe riêng, gọi qua pipe), nhắm **.NET Framework 4.8 có sẵn trong Win10/11** → vài trăm KB, không cài thêm runtime. Chỉ lo phần điều khiển (tạo/xóa snapshot...), Rust vẫn đọc file từ đường dẫn snapshot nên dữ liệu lớn không qua pipe. **Chỉ dùng nếu spike Rust thất bại.** (Đã chốt với anh: hướng hỗn hợp.)

| Phần | Cách chính | Độ khó | Dự phòng |
|---|---|---|---|
| Registry | crate `winreg` | Dễ | — |
| Service | crate `windows-service` | Dễ | `sc.exe` |
| WMI (thông tin máy, ổ đĩa) | crate `wmi` (truy vấn → struct serde) | Dễ | — |
| Duyệt & chép file, BackupRead/Write | crate `windows` | Trung bình | `robocopy /B /COPYALL` (chế độ sao lưu, giữ ACL) |
| ACL + thay SID cũ→mới | crate `windows` (`Get/SetNamedSecurityInfoW`) | Trung bình | `icacls /save` + `/substitute <SID cũ> <SID mới>` + `/restore` |
| VSS | crate `windows` (COM `IVssBackupComponents`) | Khó nhất | 1) WMI `Win32_ShadowCopy.Create` qua crate `wmi` · 2) helper C# dùng thư viện AlphaVSS |
| Scheduled task | `schtasks /query /xml` và `/create /xml` | Dễ | COM `ITaskService` |
| Wi-Fi | `netsh wlan export profile key=clear` (ra file XML) / `add profile` | Dễ | API `Wlan*` |
| Điện năng | `powercfg /export` / `/import` | Dễ | — |
| Chứng chỉ | crate `windows` (`PFXExportCertStoreEx`) | Trung bình | PowerShell `Export-PfxCertificate` |
| Cài ứng dụng | `winget` | Dễ | — |
| Store/Appx | WinRT `PackageManager` qua crate `windows` | Trung bình | PowerShell `Get-AppxPackage` xuất JSON |

Spike P0-4 quyết định VSS đi đường nào; nếu cả 2 cách Rust đều vướng mới thêm helper C#.

## UI/UX theo macOS 26 (Liquid Glass) + Migration Assistant

**Nguyên tắc hình ảnh**
- Vật liệu kính: cửa sổ dùng **Mica** (Win11) / Acrylic (Win10) qua `window-vibrancy`; thanh bên và thanh công cụ là lớp kính nổi, bo góc lớn, đổ bóng mềm; nội dung chính nền đặc để dễ đọc.
- Góc bo đồng tâm (concentric): 28 px cửa sổ → 20 px thẻ → 12 px nút/ô; khoảng cách theo lưới 4/8.
- Chữ: Segoe UI Variable (có sẵn trên Windows; **không** dùng SF Pro vì giấy phép chỉ cho nền tảng Apple), cỡ lớn cho tiêu đề, phân cấp rõ.
- Biểu tượng nét mảnh kiểu SF Symbols: dùng **Lucide** (giấy phép ISC). Không dùng tài sản/biểu tượng của Apple.
- Màu nhấn theo màu nhấn của Windows (đọc từ hệ thống); tự theo chế độ sáng/tối.
- Chuyển động spring nhẹ (Motion); tôn trọng "Giảm chuyển động", "Tắt hiệu ứng trong suốt" và High Contrast của Windows (tắt kính, dùng nền đặc).
- Thanh tiêu đề tự vẽ, kiểu macOS tối giản nhưng **nút đóng/thu nhỏ để bên phải** theo thói quen người dùng Windows.

**Luồng màn hình (học Migration Assistant)**
1. **Chào mừng**: 3 thẻ lớn — "Đây là máy cũ", "Đây là máy mới", "Dùng ổ cứng rời".
2. **Kết nối**: danh sách máy tìm thấy (biểu tượng loại kết nối: Wi-Fi / dây mạng / cáp USB-Thunderbolt), nhập IP thủ công; sau bắt tay hai máy hiện **cùng mã 6 số** → bấm "Khớp".
3. **Quét**: vòng tiến độ + các mục đang quét.
4. **Chọn** (bố cục 2 cột kiểu Finder/System Settings): thanh bên — Người dùng · Ứng dụng · Tệp & thư mục · Cài đặt; bên phải danh sách có ô tích, dung lượng, nhãn màu Xanh/Vàng/Đỏ. Bấm một ứng dụng → **sheet** trượt xuống liệt kê từng thư mục/khóa registry để tích. Chân màn hình: tổng dung lượng, dung lượng trống máy mới, ước tính thời gian.
5. **Kiểm tra trước**: danh sách cảnh báo (thiếu chỗ, khác kiến trúc, app cần hủy kích hoạt bản quyền trên máy cũ...).
6. **Đang chuyển**: tiến độ lớn, tốc độ, thời gian còn lại, Tạm dừng/Tiếp tục; danh sách mục thu gọn.
7. **Hoàn tất**: tóm tắt + **danh sách việc cần làm tay** dạng checklist + mở báo cáo + nút "Hoàn tác lần chuyển".
8. Phụ: Cài đặt (thư mục loại trừ, cổng mạng), Nhật ký.

Ngôn ngữ giao diện: tiếng Việt mặc định, chuỗi tách ra `apps/gui/src/i18n/vi.json` (tiếng Anh sau).

## Phase & task

Ký hiệu làn (lane) — mỗi làn sở hữu thư mục riêng nên chạy song song được:
**M** = tos-model/tos-package/tos-ipc (hợp đồng) · **C** = tos-core · **W** = tos-win · **T** = tos-transport · **A** = tos-apps + rules/ · **U** = apps/gui · **Q** = testlab/ + CI.
Cột "Song song" cho biết task nào có thể giao agent khác cùng lúc.

### Phase 0 — Nền móng & gỡ rủi ro (≈ 2 tuần)
Mục tiêu: chốt hợp đồng giữa các crate và chứng minh 4 điểm rủi ro trước khi viết nhiều mã.

| ID | Task | Làn | Phụ thuộc | Kết quả / tiêu chí xong |
|---|---|---|---|---|
| P0-1 | `git init`, tạo repo GitHub, workspace Cargo, rustfmt/clippy cấu hình, `CLAUDE.md` + `AGENTS.md` (luật làm việc cho agent, file cấm sửa theo làn) | Q | — | `cargo build` xanh |
| P0-2 | CI GitHub Actions `windows-latest`: fmt, clippy `-D warnings`, nextest, build GUI | Q | P0-1 | PR nào cũng chạy CI |
| P0-3 | **Hợp đồng**: kiểu trong `tos-model`, trait `Collector`/`Applier`/`Transport`, schema manifest v1 (JSON Schema xuất ra `docs/schema/`), danh sách lệnh IPC | M | P0-1 | Codex phản biện chỉ đọc (`codex exec -s read-only`); ghi ADR |
| P0-4 | Spike **VSS** bằng `windows` crate: tạo snapshot ổ C, đọc 1 file đang khóa (PST/SQLite), xóa snapshot | W | P0-1 | Chạy được trên Win10 + Win11; nếu vướng → thử WMI `Win32_ShadowCopy`; vẫn vướng → helper C# (AlphaVSS). Ghi kết quả vào ADR |
| P0-5 | Spike **agent admin + GUI user** qua named pipe (ShellExecuteEx "runas", ACL pipe chỉ cho user hiện tại) | W | P0-1 | GUI gọi `ping` sang agent admin |
| P0-6 | Spike **truyền**: tokio+rustls, 10 GB qua LAN 1 GbE, đo tốc độ, ngắt giữa chừng rồi tiếp tục | T | P0-1 | ≥ 90 MB/s trên 1 GbE; resume đúng |
| P0-7 | Spike **Tauri 2 + Mica** cửa sổ kính, thanh tiêu đề tự vẽ, sáng/tối, tắt trong suốt | U | P0-1 | Ảnh chụp trên Win10 và Win11 |
| P0-8 | Mockup tĩnh 8 màn hình (HTML trong Tauri, dữ liệu giả) + design tokens (`tokens.css`) | U | P0-7 | Anh duyệt giao diện |
| P0-9 | **Testlab**: 2 VM Hyper-V (Win10 22H2 nguồn, Win11 24H2 đích) có checkpoint; script `seed-source.ps1` tạo dữ liệu/ứng dụng mẫu có băm biết trước; `verify-target.ps1` | Q | — | Dựng lại lab trong < 15 phút |
| P0-10 | Nhập danh mục Win11Migrator (AppProfileCatalog, WingetIdMap, ExcludedApps) sang `rules/` theo schema mới, ghi `NOTICE` | A | P0-3 | Script chuyển đổi + test schema |

Song song: P0-4, P0-5, P0-6, P0-7, P0-9 cùng lúc (5 agent). P0-3 do lead làm, phải xong trước Phase 1.

> Tồn đọng Phase 0 cần thử trên máy thật: xem `docs/TON-DONG.md`.

### Phase 1 — MVP: dữ liệu người dùng qua ổ rời + LAN (CLI) (≈ 4 tuần)
Kết quả: `tos-cli` chuyển được hồ sơ người dùng giữa 2 máy, an toàn, tiếp tục được khi đứt.

| ID | Task | Làn | Phụ thuộc |
|---|---|---|---|
| P1-1 | Liệt kê user & profile (ProfileList, SID, thư mục Known Folders kể cả bị chuyển hướng OneDrive), đọc hive user khác khi họ không đăng nhập | W | P0-3 |
| P1-2 | Duyệt file: bỏ qua junction/reparse, placeholder OneDrive (không kích tải), đường dẫn dài `\\?\`, bộ lọc loại trừ mặc định, tính dung lượng | W | P0-3 |
| P1-3 | Đọc/ghi file giữ metadata: `BackupRead/BackupWrite` (ADS, ACL, thời gian), quyền SeBackup/SeRestore, đọc từ snapshot VSS | W | P0-4 |
| P1-4 | `tos-package`: ghi/đọc gói, gộp file nhỏ, chia khối 64 MB, zstd, blake3, index | M | P0-3 |
| P1-5 | `FileTransport` (ổ rời): phát hiện ổ USB (BusType), kiểm tra chỗ trống, ghi gói, đọc gói | T | P1-4 |
| P1-6 | `NetTransport`: mdns tìm máy, TLS tự ký, mã 6 số, luật tường lửa tạm, resume theo `received.jsonl`, ưu tiên card mạng cáp USB/Thunderbolt | T | P0-6, P1-4 |
| P1-7 | Planner: chọn mục, kiểm tra trước (chỗ trống, quyền admin, phiên bản, kiến trúc), ước tính thời gian | C | P1-1, P1-2 |
| P1-8 | Applier: ánh xạ user cũ→mới, đổi đường dẫn trong file cấu hình văn bản, đổi SID trong ACL, xử lý trùng tên file (giữ cả hai) | C | P1-3 |
| P1-9 | **Journal hoàn tác**: lưu bản gốc file/khóa bị ghi đè, lệnh `tos-cli rollback` | C | P1-8 |
| P1-10 | Chống ngủ máy khi chuyển, nhật ký `tracing` ra file, báo cáo JSON + HTML | C | P1-7 |
| P1-11 | `tos-cli`: `scan`, `export --to E:\`, `import --from E:\`, `send`, `receive`, `rollback`, `report` | C | P1-5..P1-10 |
| P1-12 | E2E trên testlab: Win11→Win11 qua ổ rời và LAN; cùng tên user và khác tên user; ngắt mạng giữa chừng | Q | P1-11 |

Song song: làn W (P1-1..3), làn M (P1-4), làn T (P1-5, P1-6 sau P1-4), làn Q viết kịch bản E2E trước. Làn U tiếp tục dựng GUI trên dữ liệu giả (xem Phase 3).

### Phase 2 — Cài đặt hệ thống (≈ 3 tuần)
Mỗi loại cài đặt là một cặp `Collector`/`Applier` độc lập → **rất hợp chia nhiều agent** (mỗi agent 2–3 loại, mỗi loại 1 file trong `tos-win/src/settings/`).

| ID | Loại cài đặt | Ngữ cảnh chạy |
|---|---|---|
| P2-1 | Hồ sơ Wi-Fi kèm mật khẩu | admin |
| P2-2 | Máy in mạng (máy in cục bộ: chỉ báo cài driver) | user |
| P2-3 | Ổ mạng đã map | user |
| P2-4 | Biến môi trường (user + hệ thống, PATH gộp không ghi đè) | admin/user |
| P2-5 | Hình nền, theme, chế độ tối, màu nhấn | user |
| P2-6 | Vùng, ngôn ngữ, bộ gõ, múi giờ, định dạng | user |
| P2-7 | Gói điện năng | admin |
| P2-8 | Font cài thêm | admin |
| P2-9 | File hosts, proxy | admin |
| P2-10 | VPN (rasphone.pbk) | user |
| P2-11 | Chứng chỉ cá nhân có khóa riêng xuất được (PFX, mật khẩu tạm) | user |
| P2-12 | `.ssh`, `.gitconfig`, thư mục cấu hình dev phổ biến | user |
| P2-13 | Credential Manager (mục Generic) — đọc trong phiên user nguồn, ghi trong phiên user đích | user |
| P2-14 | Thư mục loại trừ + phát hiện OneDrive/Google Drive (không chép, chỉ nhắc đăng nhập) | — |

Mỗi task: collector + applier + test snapshot + mục trong báo cáo + mục "việc làm tay" khi không làm được. Có thể giao Codex theo mẫu sau khi P2-1 làm xong làm mẫu.

### Phase 3 — Giao diện macOS-style (≈ 4 tuần, chạy song song từ Phase 1)
| ID | Task | Phụ thuộc |
|---|---|---|
| P3-1 | Khung app: cửa sổ kính, thanh bên, router, i18n, tokens, chế độ trợ năng | P0-7, P0-8 |
| P3-2 | Lớp IPC GUI ↔ agent (`tauri-specta` sinh kiểu TS), chế độ **mock** dùng dữ liệu JSON mẫu | P0-3, P0-5 |
| P3-3 | Màn Chào mừng + Kết nối (danh sách máy, mã 6 số) | P3-2 |
| P3-4 | Màn Quét + Chọn (2 cột, sheet chi tiết ứng dụng, cây thư mục ảo hóa cho danh sách lớn) | P3-2 |
| P3-5 | Màn Kiểm tra trước + Đang chuyển + Hoàn tất + Hoàn tác | P3-2 |
| P3-6 | Nối GUI với agent thật; khởi động agent bằng UAC một lần | P1-11 |
| P3-7 | Test giao diện Playwright trên chế độ mock; kiểm tra bàn phím, trình đọc màn hình, High Contrast | P3-3..5 |

Song song: P3-3, P3-4, P3-5 cho 3 agent khác nhau (mỗi màn hình 1 thư mục `src/screens/<ten>/`).

### Phase 4 — Ứng dụng tầng A: cài lại + chép cài đặt (≈ 5 tuần)
| ID | Task | Làn | Song song |
|---|---|---|---|
| P4-1 | Quét ứng dụng: khóa Uninstall (HKLM, HKLM WOW6432Node, HKCU mọi user), MSI, Store/Appx, `winget list`; khử trùng; bỏ theo `excluded.json` | A | — |
| P4-2 | Tìm mã winget (bảng map + tìm mờ), chấm độ tin cậy | A | sau P4-1 |
| P4-3 | Engine quy tắc: đọc `rules/apps/*.json` (thư mục, khóa registry, việc trước/sau, ghi chú bản quyền), mở rộng biến `%APPDATA%`... | A | sau P4-1 |
| P4-4 | Heuristic cho app chưa có quy tắc: khớp Publisher/DisplayName với thư mục AppData/ProgramData và `HKCU\Software\<Publisher>` | A | sau P4-3 |
| P4-5 | Phân loại Xanh/Vàng/Đỏ (có quy tắc/winget; chỉ chép nguyên khối/khác kiến trúc; driver/service kernel/antivirus/bản quyền gắn máy) | A | sau P4-2 |
| P4-6 | Cài trên máy đích: `winget install --silent` tuần tự, thời gian chờ, thử lại, cài xong mới chép cài đặt | A | sau P4-2 |
| P4-7 | **Viết quy tắc cho 30 app ưu tiên** (Chrome, Edge, Firefox, Cốc Cốc, Outlook, Office, Teams, Zalo, Telegram, UniKey, EVKey, VS Code, Git, Notepad++, 7-Zip, Foxit, Adobe Reader, MISA, eTax/HTKK, token chữ ký số, AnyDesk, UltraViewer, Zoom, Slack, OneNote, WinRAR, Postman, DBeaver, Docker Desktop, JetBrains) | A | **giao Codex/nhiều agent**, 5–6 app/agent, mỗi app 1 file + 1 test |
| P4-8 | Trình duyệt: bookmark, lịch sử, cài đặt, danh sách tiện ích + trang link cài lại; **không** mật khẩu (báo hướng dẫn đồng bộ) | A | song song |
| P4-9 | Outlook: PST/OST qua VSS, chữ ký, hồ sơ | A | song song |
| P4-10 | GUI: sheet chọn từng thư mục/khóa của app, nhãn màu, lý do | U | song song |
| P4-11 | E2E: máy nguồn cài 15 app mẫu bằng script → chuyển → script kiểm tra app mở được và cài đặt còn | Q | cuối phase |
| P4-12 | Việc sau của ADR 0002 (hoãn từ P1, quyết định 2026-12-09): đường dự phòng VSS qua WMI `Win32_ShadowCopy` khi COM lỗi (cần journal `ShadowID`); chép `NTUSER.DAT` của user khác từ bản chụp; báo tiến độ từng bước VSS lên GUI; cảnh báo file OneDrive đang chờ tải lên | W | song song |

### Phase 5 — Ứng dụng tầng B: chép nguyên khối (≈ 4 tuần)
| ID | Task |
|---|---|
| P5-1 | Thu thập toàn bộ app: thư mục cài, khóa HKLM/HKCU, khóa Uninstall, liên kết file, đăng ký COM, shortcut Start Menu/Desktop |
| P5-2 | Service của app: đọc cấu hình (`QueryServiceConfig`), tạo lại trên máy đích (`CreateService`), bỏ qua service kernel |
| P5-3 | Scheduled task của app: xuất XML, nhập lại, đổi user |
| P5-4 | Phát hiện runtime cần (VC++ redist, .NET, Java, WebView2) → cài bằng winget trước khi chép |
| P5-5 | Chặn trường hợp không an toàn: khác kiến trúc, có driver, app hệ thống, app đã có sẵn trên máy đích (khác phiên bản) |
| P5-6 | Kiểm tra sau chép: chạy thử exe chính với thời gian chờ, ghi kết quả vào báo cáo |
| P5-7 | E2E với 5 app không có trên winget (app nội bộ/portable/cũ) |

Song song: P5-2, P5-3, P5-4 độc lập.

### Phase 6 — Nâng cao & phát hành (≈ 4 tuần)
| ID | Task | Song song |
|---|---|---|
| P6-1 | **Chuyển tăng dần**: đồng bộ trước khi bàn giao, hôm bàn giao chỉ gửi phần đổi (theo băm/thời gian sửa) | ✔ |
| P6-2 | Mã hóa gói trên ổ rời (AES-256-GCM, khóa từ mật khẩu bằng Argon2id) | ✔ |
| P6-3 | Đường truyền qua thư mục OneDrive/Google Drive (là FileTransport với đường dẫn khác) | ✔ |
| P6-4 | Kiểm thử cáp USB bridge + Thunderbolt/USB4 trên máy thật, ghi danh sách cáp đã thử | ✔ |
| P6-5 | CLI cho IT: file cấu hình, mẫu theo phòng ban, chạy không cần người, mã thoát chuẩn | ✔ |
| P6-6 | Ký số exe (chứng chỉ code signing), đóng gói bản chạy thẳng từ USB (kiểm tra WebView2 có sẵn) | — |
| P6-7 | Tài liệu người dùng + tài liệu IT; thử nghiệm thực tế 10 máy trong công ty; sửa lỗi | — |
| P6-8 | **Hỗ trợ Windows 10 22H2** (ngoài phạm vi, chỉ làm khi người dùng yêu cầu; quyết định 2026-12-09): VSS selftest, cửa sổ Acrylic, testlab nguồn Win10 (`New-Lab.ps1 -Win10Iso`), E2E Win10→Win11 | ✔ |

**Tổng ước tính**: ~26 tuần nếu làm tuần tự với 1 người; với lead + 3–5 agent song song theo làn: **~14–16 tuần**. Ước tính thô, sẽ chỉnh sau Phase 0.

## Cách chạy nhiều agent song song

1. **Hợp đồng trước, mã sau**: Phase 0 khóa `tos-model` + trait + schema + lệnh IPC. Sau đó đổi hợp đồng phải qua lead (ADR mới).
2. **Một làn = một thư mục**: mỗi agent chỉ sửa thư mục của làn mình (ghi trong `AGENTS.md`), nên không giẫm file nhau.
3. **Mỗi agent một worktree/nhánh** (`lane/w-vss`, `lane/u-select-screen`…), mở PR; CI phải xanh; lead (Claude phiên chính) review và gộp. Chỉ một tác nhân được commit vào nhánh chính.
4. **Giao Codex** việc hàng loạt có đặc tả rõ: quy tắc 30 app (P4-7), các loại cài đặt sau khi có mẫu (P2-x), chuỗi tiếng Việt, test theo mẫu. **Claude tự viết** phần nhiều hành vi: VSS, journal hoàn tác, NetTransport, applier, giao diện.
5. **Chỉ tin kiểm tra tự động**: CI + E2E trên testlab là thước đo "xong", không tin báo cáo tự khai của agent.
6. **Song song tối đa theo phase**: P0: 5 · P1: 4 (W, M, T, U) · P2: 4–5 · P3: 3 · P4: 4–6 · P5: 3 · P6: 4.

## Quản trị dự án

- Mỗi task trên thành 1 issue GitHub (nhãn `phase-N`, `lane-X`), Project board cột: Chờ · Đang làm · Review · Xong. Milestone = phase.
- Cuối mỗi phase: demo trên testlab + báo cáo ngắn (đạt/không đạt tiêu chí, rủi ro mới).
- Rủi ro chính: VSS trong Rust (gỡ ở P0-4) · Defender chặn exe chưa ký (ký số sớm từ P1 cho bản thử) · chép nguyên khối app hỏng ngầm (P5-5/P5-6, mặc định ưu tiên tầng A) · khác SID/user làm hỏng quyền file (test ở P1-12).

## Kiểm tra (verification)

- **Đơn vị**: `cargo nextest run` cho mọi crate; snapshot manifest bằng `insta`; `proptest` cho đổi đường dẫn và ánh xạ user.
- **Tích hợp**: chạy collector/applier trên thư mục tạm và hive registry tạm (`RegLoadKey` file test).
- **E2E testlab**: khôi phục checkpoint VM → `seed-source.ps1` → `tos-cli send`/`receive` (và qua ổ rời) → `verify-target.ps1` so băm file, giá trị registry, Wi-Fi, app mở được → `tos-cli rollback` → xác minh máy về trạng thái cũ.
- **GUI**: Playwright trên chế độ mock; kiểm tra thủ công trên Win11 (Win10 ở P6-8), sáng/tối, tắt trong suốt, High Contrast.
- **Hiệu năng**: ≥ 90 MB/s trên LAN 1 GbE, 100 GB dữ liệu thật không lỗi, ngắt mạng 3 lần vẫn hoàn tất.

---

## Phụ lục A — Giải thích các API Windows dùng trong dự án

Gọi từ Rust qua crate **`windows`** (Microsoft tự sinh từ metadata chính thức, phủ toàn bộ Win32 + COM + WinRT). Một số chỗ có crate gọn hơn (`winreg`, `wmi`, `windows-service`). Phần lớn phải chạy **quyền admin**.

### A.1 Quyền & nâng quyền
- **Manifest UAC** `requireAdministrator` cho `tos-agent.exe` → Windows hỏi UAC khi chạy.
- **Đặc quyền token**: `OpenProcessToken` + `AdjustTokenPrivileges` bật `SeBackupPrivilege` (đọc mọi file bất kể ACL), `SeRestorePrivilege` (ghi mọi file, đặt chủ sở hữu bất kỳ), `SeSecurityPrivilege` (đọc/ghi SACL). Admin có sẵn các quyền này nhưng mặc định tắt, phải bật mới dùng được.

### A.2 VSS — chép file đang bị khóa
- Vấn đề: Outlook (PST), trình duyệt (SQLite), một số app khóa file khi đang chạy → chép thường báo lỗi "file đang được dùng".
- Cách làm: tạo **bản chụp tức thời** của ổ C bằng COM `IVssBackupComponents`: `InitializeForBackup` → `SetBackupState` → `GatherWriterMetadata` → `StartSnapshotSet` → `AddToSnapshotSet("C:\")` → `PrepareForBackup` → `DoSnapshotSet` → `GetSnapshotProperties` cho đường dẫn dạng `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN\` → đọc file từ đó → `BackupComplete` → giải phóng (bản chụp tự xóa).
- Lưu ý: tiến trình phải 64-bit trên Windows 64-bit; hàm tạo đối tượng trong `vssapi.dll` (cần xác minh tên export trong spike P0-4); phương án dự phòng là WMI `Win32_ShadowCopy.Create`.

### A.3 Chép file giữ nguyên thuộc tính
- `BackupRead` / `BackupWrite`: đọc/ghi file **dạng luồng sao lưu** gồm dữ liệu + alternate data streams + ACL + thuộc tính mở rộng; kết hợp SeBackup/SeRestore để không bị chặn bởi quyền.
- `CopyFileExW`: chép kèm callback tiến độ (dùng cho file đơn giản).
- Đường dẫn dài > 260 ký tự: thêm tiền tố `\\?\`.
- **Junction/reparse point** (ví dụ `Application Data` trỏ vòng lại AppData): mở với `FILE_FLAG_OPEN_REPARSE_POINT`, không đi theo → tránh lặp vô hạn.
- **Placeholder OneDrive** (thuộc tính `RECALL_ON_DATA_ACCESS`/`OFFLINE`): không đọc, vì đọc sẽ kích hoạt tải về từ mạng.
- **File mã hóa EFS**: `ReadEncryptedFileRaw`/`WriteEncryptedFileRaw` hoặc báo người dùng (khóa EFS gắn user).

### A.4 Registry
- `RegOpenKeyExW` / `RegEnumKeyExW` / `RegQueryValueExW` / `RegSetValueExW` (qua `winreg`).
- **Hive của user không đăng nhập** (máy nguồn, chỉ đọc): chép `C:\Users\<ten>\NTUSER.DAT` (kèm `.LOG1`/`.LOG2`) ra thư mục tạm rồi nạp bản chép bằng `RegLoadAppKeyW` (hive riêng của tiến trình, nhân tự gỡ khi đóng khóa hoặc tiến trình chết; cần SeBackup để chép). Hàm này từ chối (1009) hive của tài khoản đã đăng nhập tương tác: khi đó nạp bản chép bằng `RegLoadKeyW`, SeRestore chỉ bật trên luồng (ADR 0018 mục 4). Không nạp file thật vì nạp hive có ghi vào file. Máy đích cần ghi HKCU của user chưa đăng nhập thì mới dùng `RegLoadKeyW`/`RegUnLoadKeyW` (SeBackup + SeRestore).
- `RegSaveKeyExW` / `RegRestoreKeyW`: lưu/khôi phục nguyên cây khóa (dùng cho journal hoàn tác).
- **Chuyển hướng 32/64-bit**: app 32-bit ghi vào `WOW6432Node`; dùng cờ `KEY_WOW64_64KEY`/`KEY_WOW64_32KEY` để đọc đúng nhánh.
- Đổi đường dẫn: giá trị `REG_SZ`/`REG_EXPAND_SZ` chứa `C:\Users\cu` → đổi được; giá trị nhị phân chứa đường dẫn → không đổi an toàn, ghi cảnh báo.

### A.5 Người dùng, hồ sơ, quyền file
- Danh sách hồ sơ: khóa `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList` (SID → thư mục hồ sơ); `LookupAccountSidW`/`LookupAccountNameW` đổi qua lại SID ↔ tên.
- Thư mục chuẩn: `SHGetKnownFolderPath(FOLDERID_Documents, ...)` cho user hiện tại; user khác thì đọc `User Shell Folders` trong hive của họ (biết được Documents đã chuyển sang OneDrive hay ổ D).
- Máy đích chưa có hồ sơ user: `CreateProfile` (userenv.dll) tạo thư mục hồ sơ trước khi chép.
- **ACL**: `GetNamedSecurityInfoW` / `SetNamedSecurityInfoW`. SID của user cục bộ khác nhau giữa 2 máy → phải **thay SID cũ bằng SID mới** trong ACL và chủ sở hữu file. User domain giữ nguyên SID.

### A.6 Ứng dụng
- Khóa **Uninstall** (3 nơi + HKCU từng user): tên, phiên bản, hãng, thư mục cài, lệnh gỡ.
- **MSI**: `MsiEnumProductsExW` / `MsiGetProductInfoExW` (msi.dll) — chính xác hơn registry cho app MSI.
- **Store/Appx**: WinRT `Windows.Management.Deployment.PackageManager.FindPackagesForUser`.
- **winget**: gọi tiến trình `winget list` / `winget install --id ... --silent --accept-package-agreements` (đơn giản hơn dùng COM API của winget).
- **Service**: `OpenSCManagerW`, `EnumServicesStatusExW`, `QueryServiceConfigW`, `CreateServiceW` (qua `windows-service`).
- **Scheduled task**: COM `ITaskService` (hoặc gọi `schtasks /query /xml` và `/create /xml`).
- **Shortcut**: COM `IShellLinkW` đọc đích của `.lnk` → liên kết mục Start Menu với app.
- **Liên kết file / COM**: khóa `HKLM\Software\Classes` và `HKCU\Software\Classes`. Ứng dụng mặc định (`UserChoice`) có mã băm bảo vệ → không ghi được, chỉ hướng dẫn.

### A.7 Mạng & cài đặt hệ thống
- **Wi-Fi**: `WlanOpenHandle`, `WlanGetProfile` với cờ `WLAN_PROFILE_GET_PLAINTEXT_KEY` (lấy được mật khẩu khi chạy admin), `WlanSetProfile` trên máy đích.
- **Máy in**: `EnumPrintersW`; máy in mạng nối lại bằng `AddPrinterConnectionW` (phải chạy trong phiên user).
- **Ổ mạng**: `WNetEnumResourceW` đọc, `WNetAddConnection2W` với cờ `CONNECT_UPDATE_PROFILE` (phiên user).
- **Chứng chỉ**: `CertOpenStore("MY")`, `PFXExportCertStoreEx` → nhập lại bằng `PFXImportCertStore`. Khóa riêng đánh dấu "không xuất được" thì **không chuyển được** → báo.
- **Điện năng**: `powercfg /export` / `/import` (đơn giản hơn gọi API Power*).
- **Chống ngủ**: `SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)` trong lúc chuyển.
- **Tường lửa**: COM `INetFwPolicy2` thêm luật cho `tos-agent.exe` khi bắt đầu, gỡ khi xong. Mạng đang ở hồ sơ "Public" sẽ chặn tìm máy → `INetworkListManager` để phát hiện và nhắc.
- **Card mạng**: `GetAdaptersAddresses` (loại card, tốc độ, tên) → nhận ra card Thunderbolt/USB bridge để ưu tiên.
- **Ổ đĩa**: `GetDiskFreeSpaceExW`, `GetDriveTypeW`, `IOCTL_STORAGE_QUERY_PROPERTY` (BusType = USB) để nhận ổ cứng rời.
- **Phiên bản & kiến trúc**: `RtlGetVersion` (không dùng `GetVersionEx` vì trả sai), `IsWow64Process2` (nhận máy ARM64).
- **Điểm khôi phục**: `SRSetRestorePointW` — nhưng System Restore thường tắt sẵn trên Win11 và bị giới hạn 1 lần/24 giờ → **journal hoàn tác của mình mới là cơ chế chính**.

### A.8 DPAPI — vì sao mật khẩu khó chuyển
- `CryptProtectData`/`CryptUnprotectData`: Windows mã hóa bí mật bằng khóa gắn với **user + máy**. Chép file đã mã hóa sang máy khác → không giải mã được.
- Credential Manager (`CredEnumerateW` / `CredWriteW`) đọc được trong **phiên của chính user đó** → giải mã trên máy cũ, ghi lại trên máy mới (P2-13).
- Mật khẩu Chrome/Edge còn dùng **App-Bound Encryption** (chỉ chính trình duyệt giải mã được) → không chuyển; hướng dẫn bật đồng bộ hoặc xuất/nhập CSV trong trình duyệt.

### A.9 Ghép đôi an toàn
- Mỗi phiên tạo chứng chỉ tự ký (`rcgen`), TLS qua `rustls`; cả hai máy tính mã 6 số từ băm của hai chứng chỉ và hiện lên màn hình. Người dùng thấy khớp → bấm xác nhận. Kẻ đứng giữa không thể làm hai mã trùng nhau.

### A.10 Vì sao cần 2 tiến trình (GUI user + agent admin)
- Việc cần **admin**: VSS, đọc file user khác, HKLM, service, cài app, Wi-Fi có mật khẩu, tường lửa.
- Việc phải chạy **trong phiên user** (ghi vào HKCU/hồ sơ của chính họ, dùng DPAPI của họ): ổ mạng, máy in mạng, Credential Manager, chứng chỉ cá nhân.
- Cửa sổ chạy admin không nhận kéo-thả từ Explorer (Windows chặn giữa mức quyền khác nhau).
→ GUI chạy quyền user, làm luôn các việc "phiên user"; `tos-agent` chạy admin làm phần còn lại; hai bên nói chuyện qua named pipe có ACL chỉ cho user hiện tại.

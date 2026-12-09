# Tiến độ dự án Transfer OS

File này do agent **PM** (`.claude/agents/pm.md`) cập nhật. Người và agent khác không sửa tay;
muốn ghi tiến độ thì gọi PM (xem `AGENTS.md`, mục "Báo cáo tiến độ"). Trạng thái task lấy từ PR/CI,
không lấy từ lời tự khai.

Cập nhật lần cuối: 2026-12-09 12:10 (PM, tong-hop: #38, #39, #40, #41, #42, #43 đã gộp; #44, #45, #46 mở, CI `rust` đang chạy); trước đó 2026-12-09 11:50 (PM, M-4/#46 cài ADR 0010 phần M; #40 và #38 đã gộp); trước đó 11:35 (PM, T-2/#43); trước đó 11:30 (PM, W2-2/#41; #34 đã gộp); trước đó 11:25 (PM, M-3/#40 ADR 0010; #36 đã gộp 4c6699f); trước đó 11:03 (PM, W1-1/#38); trước đó 10:48 (PM, U-1/#37); trước đó 10:46 (PM, tong-hop: #28, #31, #33 đã gộp; #32, #34 CI xanh; #35, #36 CI chưa có kết quả); trước đó 10:42 (PM, C-1 PR 2/#35); trước đó 10:32 (PM, W2-1/#34); trước đó 10:25 (PM, Q-1/#32); trước đó 10:21 (PM, C-1/#33); trước đó 09:38 (lead)

## Tổng quan

- **36/70 task Xong (51,4%)**; 0 Review; 0 Chặn; 34 Chờ (trong đó P6-8 Win10 ngoài phạm vi). (P2-5..P2-9 chuyển Xong vì #38 đã gộp 04:34 UTC.)
- Phase hiện tại: **Phase 1 xong phần mã, còn P1-12 (E2E trên testlab, hoãn tới lượt VM)**; song song Phase 2 (P2-1, P2-4..P2-9, P2-12, P2-14 đã gộp; còn P2-2, P2-3, P2-10, P2-11, P2-13) và Phase 3 (P3-1..P3-5, P3-7 đã gộp; còn P3-6).
- PR mở (kiểm 12:10, cả ba MERGEABLE; `gui`, `testlab`, ba `spikes` xanh, `rust` đang chạy): #44 (làn C, C-2a 2/3: R-P3-7, planner sinh `Check` có mã, Preflight), #45 (làn C, C-2a 3/3: R-P3-4, R-P3-7, R-P1-15 phần C; `tos-agent` thật, xếp chồng sau #44), #46 (làn M, M-4: cài ADR 0010, `SettingItem.streams`, SCHEMA_VERSION 2). Đã gộp 2026-12-09: #28..#43 trừ các PR mở trên (gần nhất #38 W1, #39 TON-DONG, #40 ADR 0010, #41 W2-2, #42 C-2a 1/3, #43 T-2). `main` ở 77aed46.

## Theo phase

| Phase | Tổng task | Xong | Review | Đang làm | Chờ/Chặn | % xong |
|---|---|---|---|---|---|---|
| P0 | 10 | 10 | 0 | 0 | 0 | 100% |
| P1 | 12 | 11 | 0 | 0 | 1 | 92% |
| P2 | 14 | 9 | 0 | 0 | 5 | 64% |
| P3 | 7 | 6 | 0 | 0 | 1 | 86% |
| P4 | 12 | 0 | 0 | 0 | 12 | 0% |
| P5 | 7 | 0 | 0 | 0 | 7 | 0% |
| P6 | 8 | 0 | 0 | 0 | 8 | 0% |
| **Tổng** | **70** | **36** | **0** | **0** | **34** | **51,4%** |

## Bảng task

| ID | Task (ngắn) | Làn | Trạng thái | PR / nhánh | Ghi chú |
|---|---|---|---|---|---|
| P0-1 | git init, workspace, luật agent, CI khung | Q | Xong | commit 5f931aa (thẳng main) | Căn cứ: git log có "P0-1: khung workspace Rust, luật agent, CI, kế hoạch"; không có PR mang ID |
| P0-2 | CI GitHub Actions | Q | Xong | `.github/workflows/ci.yml` (thẳng main, cùng 5f931aa) | Căn cứ: file ci.yml tồn tại, PR #1..#22 đều có check `rust`. Chưa chạy `spikes/` và `apps/gui` trong CI (TON-DONG) |
| P0-3 | Hợp đồng giữa các crate | M | Xong | #1 `lane/m-contracts` | `docs/adr/0001-hop-dong.md`, `docs/schema/` có mặt |
| P0-4 | Spike VSS | W | Xong | #4 `lane/w-vss` | ADR 0002. T0-2 (Win10) ngoài phạm vi (P6-8) |
| P0-5 | Spike agent admin + GUI qua named pipe | W | Xong | #3 `lane/w-agent-pipe-spike` | ADR 0003. Chờ thử máy thật T0-3, T0-4 |
| P0-6 | Spike truyền mạng | T | Xong | #6 `lane/t-transport-spike` | ADR 0004. Chờ thử máy thật T0-1 (≥ 90 MB/s trên 1 GbE) |
| P0-7 | Spike Tauri 2 + Mica | U | Xong | #5 `lane/u-gui-shell` | ADR 0005. Ảnh Win10 (T0-5) ngoài phạm vi |
| P0-8 | Mockup 8 màn hình + tokens | U | Xong | #5 `lane/u-gui-shell` | Chờ thử máy thật T0-6 (anh duyệt giao diện) |
| P0-9 | Testlab Hyper-V | Q | Xong | commit c05e07c (thẳng main) + #7 | Căn cứ: thư mục `testlab/` có New-Lab/seed/verify. Chờ thử máy thật T0-7, T0-8 |
| P0-10 | Nhập danh mục Win11Migrator sang rules/ | A | Xong | #2 `lane/a-rules-import` | `rules/NOTICE.md`, `rules/apps/`, `excluded.json`, `winget-map.json` có mặt |
| P1-1 | Liệt kê user & profile | W | Xong | #12 | |
| P1-2 | Duyệt file | W | Xong | #12 | |
| P1-3 | Đọc/ghi file giữ metadata, VSS | W | Xong | #12 | |
| P1-4 | tos-package | M | Xong | #9 | ADR 0006 |
| P1-5 | FileTransport | T | Xong | #13 | |
| P1-6 | NetTransport | T | Xong | #13 | Chờ thử máy thật T0-1 |
| P1-7 | Planner | C | Xong | #11 | |
| P1-8 | Applier | C | Xong | #11 | ADR 0007 (ReserveBackup) ở #14 |
| P1-9 | Journal hoàn tác | C | Xong | #10 | |
| P1-10 | Chống ngủ, tracing, báo cáo | C | Xong | #11 | |
| P1-11 | tos-cli + nối API Windows thật | C | Xong | #15, #16 | Gộp 2026-12-09; review #16 sửa 4 lỗi chặn trước khi gộp. Việc còn để sau: `docs/TON-DONG.md` |
| P1-12 | E2E testlab Win11→Win11 | Q | Chờ (hoãn tới lượt VM) | — | Hết phụ thuộc mã; hoãn tới lượt VM (xem "Lượt chạy VM/máy thật"); cần testlab (T0-7), hướng dẫn ở `testlab/README.md` |
| P2-1 | Wi-Fi | W | Xong | #18 | Mẫu cho các loại sau. Chưa nối vào `tos-cli`; chưa thử máy thật |
| P2-2 | Máy in mạng | W | Chờ | — | Nên giao Codex theo mẫu sau khi P2-1 gộp |
| P2-3 | Ổ mạng map | W | Chờ | — | Như P2-2 |
| P2-4 | Biến môi trường | W | Xong | #18 | Lead sửa che giá trị theo ADR 0008. Chưa nối vào `tos-cli` |
| P2-5 | Hình nền, theme | W | Xong | #38 | personalization.rs: chế độ tối, màu nhấn, hình nền (≤ 32 MiB trong payload). Chưa chuyển CurrentTheme. Chờ thử máy thật: SPI_SETDESKWALLPAPER |
| P2-6 | Vùng, ngôn ngữ, bộ gõ | W | Xong | #38 | regional.rs. Chưa chuyển system locale. Chờ thử máy thật: SetDynamicTimeZoneInformation, hiệu lực ngôn ngữ/bộ gõ sau đăng nhập lại |
| P2-7 | Gói điện năng | W | Xong | #38 | power.rs qua API Power*. Chờ thử máy thật: PowerDuplicateScheme/PowerWrite*/PowerSetActiveScheme/PowerDeleteScheme |
| P2-8 | Font | W | Xong | #38 | font.rs: hoàn tác xóa đúng file đã thêm (BLAKE3). Chờ thử máy thật: AddFontResourceW/RemoveFontResourceW, ghi C:\Windows\Fonts + HKLM, MoveFileExW hẹn xóa |
| P2-9 | hosts, proxy | W | Xong | #38 | hosts.rs ghi nguyên tử, proxy.rs WinHTTP/WinINET. Chờ thử máy thật: ReplaceFileW khi có Defender, WinHttpSetDefaultProxyConfiguration, InternetSetOptionW. Chưa nối vào `tos-cli` |
| P2-10 | VPN | W | Chờ | — | Như P2-2 |
| P2-11 | Chứng chỉ PFX | W | Chờ | — | Claude tự viết (khóa riêng). Chặn gộp tới khi có DACL journal (ADR 0008 mục 6) |
| P2-12 | .ssh, .gitconfig, dev config | W | Xong | #18 | Chưa nối vào `tos-cli` |
| P2-13 | Credential Manager | W | Chờ | — | Phiên user, đụng DPAPI: Claude tự viết. Chặn gộp tới khi có DACL journal (ADR 0008 mục 6) |
| P2-14 | Loại trừ + phát hiện OneDrive/GDrive | W | Xong | #18 | Chưa nối vào `source::prepare` của `tos-cli` |
| P3-1 | Khung app GUI | U | Xong | #17 | |
| P3-2 | Lớp IPC + mock | U | Xong | #17 | |
| P3-3 | Màn Chào mừng + Kết nối | U | Xong | #20 | Đã gộp 2026-12-08 19:02 (phiên báo còn mở: lệch). Worktree `trusting-lumiere-4882f4` dọn được |
| P3-4 | Màn Quét + Chọn | U | Xong | #22 | Đã gộp 2026-12-08 19:02 (phiên báo còn mở: lệch). Worktree `magical-saha-b06cc6` dọn được |
| P3-5 | Kiểm tra trước, Đang chuyển, Hoàn tất, Hoàn tác | U | Xong | #19 | Gộp 2026-12-09 02:05 |
| P3-6 | Nối GUI với agent thật | U | Chờ | — | P1-11 đã gộp: làm được |
| P3-7 | Test Playwright chế độ mock | U | Xong | #37 | Gộp 2026-12-09 04:02 UTC. CI chưa chạy Playwright (chờ làn Q thêm bước vào job `gui`). Narrator/NVDA thật và cửa sổ Tauri thật: chờ thử máy thật (R-P3-9) |
| P4-1 | Quét ứng dụng | A | Chờ | — | Phụ thuộc đủ (P0-3 xong); có thể bắt đầu |
| P4-2 | Tìm mã winget | A | Chờ | — | Sau P4-1 |
| P4-3 | Engine quy tắc | A | Chờ | — | Sau P4-1 |
| P4-4 | Heuristic app chưa có quy tắc | A | Chờ | — | Sau P4-3 |
| P4-5 | Phân loại Xanh/Vàng/Đỏ | A | Chờ | — | Sau P4-2 |
| P4-6 | Cài trên máy đích bằng winget | A | Chờ | — | Sau P4-2 |
| P4-7 | Quy tắc 30 app ưu tiên | A | Chờ | — | Hợp giao Codex (5–6 app/agent) khi P4-3 xong |
| P4-8 | Trình duyệt | A | Chờ | — | Song song, sau P4-3 |
| P4-9 | Outlook PST/OST qua VSS | A | Chờ | — | Song song, sau P4-3 |
| P4-10 | GUI sheet chọn thư mục/khóa app | U | Chờ | — | Nên sau P3-4 (đã xong) và P4-3 |
| P4-11 | E2E 15 app mẫu | Q | Chờ | — | Cuối phase |
| P4-12 | Việc sau ADR 0002 (WMI dự phòng, NTUSER.DAT user khác, tiến độ VSS lên GUI, cảnh báo OneDrive chờ tải) | W | Chờ | — | Hoãn từ P1 (R-P1-18), quyết định 2026-12-09 |
| P5-1 | Thu thập toàn bộ app | A | Chờ | — | Sau Phase 4 |
| P5-2 | Service của app | W | Chờ | — | Độc lập P5-3, P5-4 |
| P5-3 | Scheduled task của app | W | Chờ | — | Độc lập |
| P5-4 | Phát hiện runtime cần | A | Chờ | — | Độc lập |
| P5-5 | Chặn trường hợp không an toàn | A | Chờ | — | |
| P5-6 | Kiểm tra sau chép | A | Chờ | — | |
| P5-7 | E2E 5 app không có trên winget | Q | Chờ | — | |
| P6-1 | Chuyển tăng dần | C | Chờ | — | |
| P6-2 | Mã hóa gói AES-256-GCM | M | Chờ | — | Tới khi có, CLI/GUI hiện cảnh báo gói chưa mã hóa (ADR 0008 mục 5) |
| P6-3 | Đường truyền OneDrive/GDrive | T | Chờ | — | |
| P6-4 | Thử cáp USB bridge/Thunderbolt | Q | Chờ | — | Cần máy thật |
| P6-5 | CLI cho IT | C | Chờ | — | |
| P6-6 | Ký số exe, bản chạy từ USB | Q | Chờ | — | |
| P6-7 | Tài liệu, thử nghiệm 10 máy | Q | Chờ | — | |
| P6-8 | Hỗ trợ Windows 10 22H2 | W | Ngoài phạm vi | — | Người dùng quyết 2026-12-09: chỉ Win11, Win10 làm khi cần. Gồm T0-2, T0-5 |

(Làn ở Phase 2 và các task P4-10, P5, P6 là suy ra từ nội dung vì KE-HOACH.md không ghi làn cho các bảng này; chỉnh nếu lead phân khác.)

## Phiên đang chạy

| Phiên | Làn | Task | Nhánh / worktree | PR | Trạng thái |
|---|---|---|---|---|---|
| Plan Phase 3 và Phase 2 (lead P2–P3) | lead | điều phối P2, P3 | checkout chính | — | Đang chạy |
| Ứng dụng sao chép dữ liệu giữa hai máy (lead P0–P1) | lead | điều phối P0, P1 | checkout chính | — | Idle |
| Thứ tự ưu tiên Phase 2 | M | ADR 0008 | `lane/m-adr-0008-bi-mat` / `m-adr-0008` | #21 (đã gộp) | Idle, có thể đóng |
| lane-m-adr8-che-debug | M | M-4: cài ADR 0010 phần M (tos-model/tos-package/tos-ipc/schema; M-3/#40 đã gộp 42fef64) | `lane/m-adr-0010-cai` / `lane-m-adr8-che-debug-51ef6e` | #46 (mở, MERGEABLE, CI đang chạy) | Chờ CI và lead gộp |
| adr8 cảnh báo gói (GUI) | U | ADR 0008 mục 5 | `lane/u-adr8-canh-bao-goi` / `lane-u-adr8-canh-bao-goi-7f795d` | #25 (đã gộp) | Idle, có thể đóng |
| adr8 DACL journal (W+C) | W+C | ADR 0008/0007 mục 5 (không thuộc task Pn-m) | `lane/w-adr8-dacl-journal` / `lane-w-adr8-dacl-journal-9355ad` | #29 (đã gộp) | Idle, có thể đóng |
| W1-1 (phiên con của lead P2–P3; worktree `hopeful-mendeleev-742e6d`) | W | P2-5..P2-9, R-P2-2, R-P2-3, R-P2-4 | `lane/w-p2-round2` (đã gộp các nhánh con `lane/w-p2-5-6`, `w-p2-7-8`, `w-p2-9`) | #38 (mở, MERGEABLE, CI `rust` đang chạy) | Chờ CI và lead gộp |
| Q-1 (worktree `musing-benz-77cd02`) | Q | R-P1-3, R-P1-4, R-P1-5 | `lane/q-ci-testlab` / `musing-benz-77cd02` | #32 (mở, MERGEABLE, 71a12e0; CI đang chạy 2/6 xanh) | Đã rebase và áp 3 quyết định lead; chờ CI xanh rồi lead gộp |
| Thư mục share trên 10.10.10.41 | — | chưa rõ (không thuộc task nào) | checkout chính | — | Chờ người dùng trả lời |
| P3-5 rồi P3-7 / U-1 (phiên `local_1ee1c949-3c98-4ba5-913a-9953a7114bba`) | U | P3-7, R-P3-1, R-P3-2 (trước đó P3-5, #19 đã gộp) | `lane/u-p3-7-playwright` / `sad-cartwright-ba20e2` | #37 (mở, MERGEABLE, CI `rust` đang chạy) | Chờ CI và lead gộp |
| P3-4: màn Quét + Chọn | U | P3-4 | `lane/u-p3-4-quet-chon` / `magical-saha-b06cc6` | #22 (đã gộp) | Idle, có thể đóng |
| P3-3: màn Chào mừng + Kết nối | U | P3-3 | `lane/u-p3-3-chao-mung-ket-noi` / `trusting-lumiere-4882f4` | #20 (đã gộp) | Idle, có thể đóng |
| W2-1 (worktree `lane-w-p1-dd7c38`) | W2 | R-P3-3, R-P1-14, R-P2-5 | `lane/w-pipe-handles` / `lane-w-p1-dd7c38` | #34 (đã gộp) | Idle (tiếp tục W2-2, xem dòng dưới) |
| T-2 (phiên `local_b5211b3b-2da9-422e-bc45-221d3275a4c0`, nhận việc từ `local_df616f8c-48d4-4574-b18f-d5af1e00e301`) | T | R-P1-17, ADR 0009 mục 2 (phần T), R-P1-9 (phần T) | `lane/t-huy-ghep-doi` / worktree `lane-t-p1-9bbc5c` (tạo lại) | #43 (mở, MERGEABLE, CI đang chạy lúc ghi: testlab xanh, rust/gui/p0-4/p0-5/p0-6 chưa xong) | Chờ CI và lead gộp |
| W2-2 (cùng worktree `lane-w-p1-dd7c38`, phiên `local_26d19edf-ba2c-4cd2-82c0-85d165b5954c`) | W2 | R-P1-15, R-P1-14, R-P3-7 (phần W) | `lane/w-profile-delete` / `lane-w-p1-dd7c38` | #41 (mở, CI đang chạy lúc ghi: testlab xanh, rust/gui/p0-4/p0-5/p0-6 chưa xong) | Chờ CI và lead gộp |
| C-1 vòng 1: tồn đọng tos-cli | C | R-P1-6..13 | `lane/c-p1-con-sot` / `modest-proskuriakova-71cf82` | #33 (đã gộp 10:40) | Idle, có thể đóng |
| C-1 vòng 1, PR 2: nối cài đặt Phase 2 vào tos-cli | C | R-P2-8, R-P2-11 | `lane/c-p2-noi-cli` / `modest-proskuriakova-71cf82` | #35 (mở, CI chưa có kết quả, CONFLICTING) | Chờ rebase lên main, CI, lead gộp |
| P1-11: tos-cli + nối API Windows thật | C | P1-11 | `lane/c-p1-cli` / `modest-proskuriakova-71cf82` | #16, #15 (đã gộp) | Idle, có thể đóng |
| ADR 0008 mục 5: cảnh báo gói chưa mã hóa (CLI) | C | ADR 0008 mục 5 (không thuộc task Pn-m) | `lane/c-adr8-canh-bao-goi` / `lane-c-adr8-canh-bao-goi-8678b3` | #26 (đã gộp) | Idle, có thể đóng |
| (không có phiên riêng) | W | P2-1, P2-4, P2-12, P2-14 | `lane/w-p2-round1` / `w-p2-round1` | #18 (đã gộp) | — |
| Các phiên đã gộp xong (P1-5/6, P1-7..10, P1-1..3, P1-4, P0-6, P0-9, P0-7/8, P0-5) | — | — | — | #13, #10, #11, #12, #9, #6, #7, #5, #3 | Idle |

## Cần lead chú ý

**Cập nhật 12:10:** #38, #41, #42, #43 đã gộp (mục "PR chờ gộp" và các mục W1-1/W2-2/T-2 phía dưới là lịch sử, còn các câu hỏi vẫn chờ quyết). Chờ CI `rust` của #44, #45, #46; thứ tự gộp: #44, rồi #45 (xếp chồng), #46 độc lập (rebase thêm `streams: vec![]` nếu cần). Rủi ro #46: payload font/hình nền #38 > 64 KiB sẽ bị manifest bản 2 từ chối, nên làn C chưa nối FontCollector/PersonalizationCollector tới khi W chuyển sang luồng. Worktree đã gộp có thể dọn: `lane-w-p1-dd7c38` (#41), `lane-t-p1-9bbc5c` (#43).

**#46 (làn M, M-4: cài ADR 0010 phần M, ADR chuyển "đã duyệt")**: chờ CI xanh rồi gộp (CI lúc 11:50: `rust`, `gui`, spikes đang chạy). Rủi ro: payload base64 font/hình nền của #38 thường > 64 KiB nên manifest bản 2 sẽ bị validate từ chối; `tos-cli` chưa nối FontCollector/PersonalizationCollector nên chưa vỡ, làn C KHÔNG được nối hai collector này trước khi W chuyển sang luồng. #41/#42/#43 có thể cần thêm `streams: vec![]` khi rebase. Việc còn lại sau #46: W (font/hình nền sang luồng, setting_space, token+AccessCheck, staging bằng handle), C (open(item) cho cài đặt, manifest_version, staging + stream_files, planner setting_space), U (sinh lại `apps/gui/src/ipc/types.ts` đang lệch schema, mock-data schema_version); T không có việc. #40 (ADR 0010) và #38 đã gộp.

**PR chờ gộp** (điều phối được phép gộp khi CI xanh): #37 (làn U, U-1: P3-7, R-P3-1, R-P3-2; MERGEABLE, CI `rust` đang chạy), #34 (CI xanh, gộp được; báo W1 vì sửa một dòng `wifi.rs`), #32 (đã rebase, MERGEABLE; chờ CI 71a12e0 xanh; 3 điểm lead đã áp), #36 (làn M, ADR 0009 phần M, chờ CI; gộp trước khi giao C-2, W2-2, U-2), #35 (làn C, R-P2-8 + R-P2-11; CONFLICTING, chờ rebase và CI). Đã gộp 2026-12-09: #15, #16, #18, #19, #21, #23..#29, #31, #33.

**ADR 0008 đã cài xong** (`docs/adr/0008-che-bi-mat.md`): #27 làn M (`Debug` che bí mật, lỗi serde của gói/IPC, điều cấm trong `AGENTS.md`), #29 làn W+C (DACL chỉ BA+SY cho thư mục journal và `backup/`, từ chối mở khi có mục cài sẵn, lỗi serde của journal), #26 làn C và #25 làn U (cảnh báo gói chưa mã hóa). P1-12 có Wi-Fi và việc gộp P2-11, P2-13 hết bị chặn. Còn lại: ACE cho SID task và niêm phong file giữ chỗ (ADR 0007 mục 5–6, việc của `tos-agent` khi có `ReserveBackup`); xóa journal hết hạn (P6).

**Lead đã quyết (review ADR 0008):**
- #29: chạy không admin thì DACL gồm BA + SY + chính user và log warn — chấp nhận (`tos-cli` thật đòi admin, agent chạy SYSTEM).
- #27: không thêm hàm mô tả lỗi serde công khai trong `tos-model`; `journal.rs` đã tự che trong #29.
- #26: trường `Env.warn` công khai trong `tos-cli` — chấp nhận (không phải hợp đồng `tos-model`).
- R-P3-8 (người dùng quyết 2026-12-09): **không** hiện cảnh báo gói chưa mã hóa khi máy mới nhập gói từ ổ rời; giữ đúng ADR 0008 mục 5.

**W1-1 chờ lead (#38):**
1. Dữ liệu file của mục Setting (font, hình nền) đi trong payload base64, làm manifest lớn (hình nền ≤ 32 MiB). Giữ cách này hay mở ADR cho luồng dữ liệu file của mục Setting trong gói?
2. Gộp #38 khi CI xanh. Hạn chế đã biết: hoàn tác để lại khóa registry và thư mục rỗng do áp tạo; chưa chuyển theme và system locale.
3. Làn C (C-2) cần nối collector/applier P2-5..P2-9 và env user (R-P2-2) vào `tos-cli`, đổi `source::prepare` sang `CloudExclusions::patterns_for` (R-P2-3).
4. Lệch lịch trình: bảng này còn ghi #34, #36, #37 là mở trong khi gh báo đã gộp (04:02 UTC trở về trước); lead/tong-hop kế tiếp cần làm mới.

**C-1 chờ lead quyết (#33):**
1. Hợp đồng làn T cho R-P1-9 (kiểm chỗ trống trước khi nhận): `Msg::Open { package_id, total_bytes }` + `NetReceiver::serve` nhận hàm `check(total_bytes)`, từ chối khi ổ còn ít hơn 2 × cỡ gói.
2. ADR cho `tos-model`: thêm trường vào `Manifest` để báo cáo máy mới liệt kê file đọc lỗi ở máy cũ (hiện chỉ có ở cảnh báo/log máy cũ).
3. `tos-transport`: máy nhận gõ "n" khi so mã vẫn chờ máy gửi khác (không thoát mã 5): giữ hay đổi.
4. (Đã xong) #33 gộp 10:40; PR 2 là #35. Làn Q cần bổ sung `testlab/README.md`: mã thoát 130, mã 6 ở máy cũ, vị trí nhật ký mới.

**C-1 PR 2 (#35):** thêm collector Wi-Fi/env/devconfig vào `source::prepare`; máy mới áp mục Admin qua applier, mục User thành việc làm tay (R-P2-11 cách a; chỉ file dưới gốc Profile(SID) như devconfig được chép). Biến môi trường user làm tay tới khi R-P2-2 gộp (W1); `cloud.rs` chưa nối (chờ tách `exclusion_patterns`). Collector/applier thật chưa chạy qua tos-cli trên máy thật: cần E2E testlab (gắn T1-x/R-P1-12). Lead quyết: gộp #35 sau khi rebase và CI xanh.

**U-1 chờ lead quyết (#37):** (1) gộp #37 khi CI xanh; (2) #37 xóa khóa `select.details` trong `vi.json`: có thể xung đột nếu PR khác (U-2) dùng khóa này. Sau khi #32 gộp, làn Q (Q-2) thêm vào job `gui`: `npx playwright install --with-deps chromium` + `npm run test:e2e`; tới lúc đó Playwright chỉ chạy trên máy dev (tự khai 14 passed). P3-6 (R-P3-5) chưa làm theo chỉ đạo, chờ U-2.

**T-2 chờ lead (#43, làn T, CI đang chạy):** quyết bốn điểm: (1) hủy là dứt điểm theo đối tượng: ghép lại thì tạo `NetSender`/`NetReceiver` mới; (2) hủy ghép đôi khác dừng chuyển: muốn nối lại được thì drop sink; đề nghị ghi vào ADR 0009; (3) kiểm chỗ trống tính cả gói khi đã có phần nhận dở; (4) `put` chỉ hủy được ở chỗ chờ `ack`. Hợp đồng R-P1-9 của C-1 (điểm 1) làm theo hướng (a), tương thích ngược (không tăng VERSION). Làn C (C-2b) cần nối: `tos-cli send` đặt `total_bytes`; `receive`/agent gọi `set_space_check` với `tos_win::disk::free_bytes_of`; agent `cancel_pair` dùng `CancelHandle` và phát `Unpaired`; `send` dừng khi gặp `PeerCancelled`. Chưa test `discover_with` (socket mDNS có thể bật hộp thoại tường lửa); thử hai máy thật gom vào lượt VM. Ngoài làn: `Cargo.lock` thêm `tracing` cho `tos-transport` (crate đã có trong workspace). Điểm 3 của C-1 (máy nhận gõ "n" vẫn chờ máy khác) đã đổi: nay gửi `cancel` khi `confirm` false, cách đếm `failures` giữ nguyên. Sự cố quy trình của phiên T-2: thư mục worktree cũ bị dọn nên lệnh tạo nhánh đầu chạy nhầm ở checkout chính; đã trả về `main`, giữ nguyên thay đổi chưa commit của `docs/TIEN-DO.md`, xóa nhánh nhầm, tạo lại worktree đúng (kiểm 11:28: checkout chính ở nhánh hiện tại, chỉ `docs/TIEN-DO.md` thay đổi).

**W2-2 chờ lead (#41, làn W2, CI đang chạy):** quyết ba điểm: (1) xóa `create_profile` cũ (hiện là hàm bọc mỏng của `create_profile_ex`, cho `tos-core`) sau khi C-2 chuyển sang `_ex`; (2) `CreateProfile` thành công mà đọc `dir_id` lỗi thì hiện trả Err và journal không ghi `ProfileCreated` (hồ sơ có thể mồ côi); (3) khóa ProfileList có mà thư mục mất thì coi là `Existed`. Ngoài làn: `tos-win/Cargo.toml` thêm feature `Win32_System_RestartManager` và dependency `tracing`; `Cargo.lock` chỉ thêm tracing vào tos-win. Chưa chạy: `profile::tests::create_and_delete_profile_as_admin` (cần admin + `TOS_TEST_PROFILE_USER` = user cục bộ chưa có hồ sơ; gom vào lượt VM); đề xuất làn Q thêm vào job CI "tos-win admin tests". Mở khóa C-2b khi #41 gộp.

**W2-1 chờ lead quyết (#34):** (1) gộp #34; (2) #34 sửa một dòng `use` trong `crates/tos-win/src/settings/wifi.rs` (thư mục của W1, phiên `local_76239370-6c4e-4c39-8255-f7081a6d542e`): phối hợp thứ tự gộp với W1; (3) làn Q thêm test `launches_agent_through_uac` vào job CI "tos-win admin tests" (đề xuất trong PR). Chưa thử tay: UAC over-the-shoulder và bấm "Không" ở UAC (cần testlab, gắn T0-3/T0-4). R-P1-14 phần C (dùng `open_beneath`/`open_child` trong `applier.rs`, bỏ `shortcut:`) và R-P3-4 (`tos-agent` dùng pipe) chờ C-2.

**ADR 0009 đã duyệt (người dùng, 2026-12-09), #31 đã gộp:** bốn điểm chấp nhận (Preflight là struct; `dir_id` trong `JournalAction::ProfileCreated`; thêm `CheckCode`; `start` trả lời khi đã nhận việc). M-2 đang cài (#36); W2-2, C-2, U-2 giao sau khi #36 gộp (R-P3-7, R-P1-15).

**#32 (Q-1): 3 điểm lead đã quyết và Q-1 đã áp (11:02); còn lại: thêm dòng T1-7, T1-8, T2-1..T2-5, T3-1..T3-2 vào `TON-DONG.md`, gộp khi CI xanh.** (Lịch sử câu hỏi: (1) xóa `spikes/p0-6-transport` (đã có `tos-transport`) hay giữ job CI; (2) chủ sở hữu file là Administrators/SYSTEM có tính đạt không, hay bắt buộc là user mới; (3) `Run-E2E.ps1` chạy trên host (cần chuyển VHDX, ngắt mạng) thay vì trong VM: đồng ý không. Đề xuất thêm vào `TON-DONG.md`: T1-7 (Run-E2E), T1-8 (New-Lab trên host bản địa hóa), T2-1..T2-5, T3-1..T3-2 (danh sách ở mô tả #32); R-P2-12 và R-P3-9 đang chờ đúng các dòng này.

**Lệch lời tự khai / thông tin:**
- Phiên C-1 báo #33 "vẫn mở", GitHub ghi #33 **đã gộp** 2026-12-09 03:40Z (10:40 giờ địa phương). #31 (ADR 0009) cũng đã gộp 03:30Z dù bảng trên ghi chờ duyệt. Đã đồng bộ 10:46.
- Lỗi môi trường CI, không phải lệch lời tự khai: job `spikes (p0-5-agent-pipe)` đỏ ở test `pipe_acl_allows_only_user_and_system` vì runner chạy bằng Administrator gốc (RID 500), Windows xuất SID đó dạng viết tắt "LA" trong SDDL nên phép so chuỗi lệch (ACL vẫn đúng). Đã sửa ở commit 769c5e6 (đổi "LA" về SID trước khi so khi user là RID 500; sửa ngoài làn Q, trong `spikes/`, ghi ở mô tả #32). Lần chạy CI mới (kiểm 10:30): `spikes (p0-5-agent-pipe)` xanh, `testlab` và `spikes (p0-4-vss)` xanh; `rust`, `gui`, `spikes (p0-6-transport)` đang chạy, chờ CI.
- Phiên W2-1 tự báo: đầu phiên lỡ đổi nhánh checkout chính sang `lane/w-pipe-handles` vài giây rồi trả về `main`. Kiểm 10:32: checkout chính ở `main`, chỉ `docs/TIEN-DO.md` thay đổi chưa commit (đúng).
- Danh sách phiên báo PR #20 (P3-3) và #22 (P3-4) "mở", nhưng GitHub ghi cả hai **đã gộp** 2026-12-08 19:02. Đã ghi task Xong theo GitHub.

**Worktree có thể dọn (nhánh đã gộp):** `trusting-lumiere-4882f4` (#20), `magical-saha-b06cc6` (#22), `modest-proskuriakova-71cf82` (#16), `m-adr-0008` (#21), `w-p2-round1` (#18), `lane-m-adr8-che-debug-51ef6e` (#27), `lane-w-adr8-dacl-journal-9355ad` (#29), `lane-c-adr8-canh-bao-goi-8678b3` (#26), `lane-u-adr8-canh-bao-goi-7f795d` (#25). Nhánh `lane/c-p1-core`, `lane/m-p1-package`, `lane/t-p1-transport`, `lane/w-p1-profile-walk-backup`, `claude/lane-*` là nhánh cũ đã gộp, có thể xóa.

**Tồn đọng máy thật** (`docs/TON-DONG.md`): T0-1, T0-3, T0-4, T0-6, T0-7, T0-8 đều **chưa có kết quả**; T0-2, T0-5 ngoài phạm vi (Win10, P6-8).

**Việc kỹ thuật còn mở:** CI chưa chạy `spikes/` và `apps/gui` (làn Q), chưa xếp lịch. Việc để sau của P1-11 (log trên máy cũ, Ctrl+C khi `receive`, dọn `incoming`, test SID khác, ...) ghi ở `docs/TON-DONG.md` (#24). Từ review #18: hoàn tác biến môi trường của user ghi vào HKCU của tiến trình đang chạy, không theo `JournalEntry::user`, cần xử lý khi nối rollback cài đặt; `exclusion_patterns` của P2-14 trộn đường dẫn gốc hồ sơ và gốc ổ, cần tách khi nối vào `tos-cli`; `wlanapi.dll` liên kết trực tiếp (exe không chạy trên Windows Server không có WLAN): sửa ở #34 (R-P2-5), chờ gộp.

## Tồn đọng P1, P2, P3

Rà soát `ra-soat-ton-dong` 2026-12-09 09:40, trên `origin/main` `bdb2b91` (PR #1..#29 đã gộp, trừ #28 của PM). Mục tiêu: P1, P2, P3 trọn vẹn.
Làn W chia hai khối cùng lúc: **W1** chỉ sửa `crates/tos-win/src/settings/`, **W2** chỉ sửa file ngoài `settings/` của `tos-win` (chung `Cargo.toml`/`lib.rs`, xung đột nhỏ, rebase khi gộp).
Khối = một phiên. Vòng 1 giao ngay; vòng sau giao khi vòng trước đã gộp.

| ID | Phase | Làn | Việc | Nguồn | Loại | Giao cho | Trạng thái |
|---|---|---|---|---|---|---|---|
| R-P1-1 | P1 | Q | P1-12 E2E testlab: T1-1..T1-6 (ổ rời, LAN ngắt/nối lại, tài khoản chưa đăng nhập, khác SID, luật tường lửa, cáp USB/Thunderbolt) kèm Wi-Fi (đã đủ điều kiện ADR 0008 mục 6 sau #29) | KE-HOACH P1-12; TON-DONG T1-1..T1-6 | máy thật | Người dùng | Hoãn — lượt VM |
| R-P1-2 | P1 | Q | Dựng và thử testlab: T0-1 (≥ 90 MB/s 1 GbE), T0-3, T0-4 (UAC), T0-7, T0-8; T0-6 duyệt mockup (mắt người) | TON-DONG Phase 0 | máy thật | Người dùng | Hoãn — lượt VM |
| R-P1-3 | P1 | Q | CI chạy `spikes/*` (`cargo test --manifest-path`) và `apps/gui` (`npm ci && npm run build && npm test`, `cargo clippy` trong `src-tauri`) | TON-DONG (review P0); ADR 0004, 0005; #17 | agent | Q-1 | Review #32 (đã rebase, MERGEABLE; CI 71a12e0 đang chạy) |
| R-P1-4 | P1 | Q | Testlab: Test-Scripts kiểm đúng mục FAIL; kiểm thời gian/ACL file; verify không dừng cả lượt khi một file lỗi IO; băm ADS đọc lại từ đĩa; New-Lab tìm integration service theo GUID | TON-DONG (review P0) | agent | Q-1 | Review #32 (đã rebase; CI 71a12e0 đang chạy; verify siết kiểm chủ sở hữu) |
| R-P1-5 | P1 | Q | `testlab/Run-E2E.ps1` chạy tự động kịch bản T1-1..T1-5 trong VM (người dùng chỉ chạy một lệnh), tự gọi `verify-target.ps1`; thêm kiểm ACL/SID vào verify (T1-4) | `testlab/README.md` mục E2E; TON-DONG T1-4 | agent (không tuyên bố đạt khi chưa chạy trên VM) | Q-1 | Review #32 (đã rebase; CI 71a12e0 đang chạy); chưa chạy thật trên VM/host |
| R-P1-6 | P1 | C | `scan`/`export`/`send` ghi log `C:\ProgramData\TransferOS\logs\tos.log` lên máy cũ (trái luật "máy nguồn chỉ đọc"): ghi log vào gói trên ổ rời hoặc chỉ ra màn hình | TON-DONG (review P1-11) | agent | C-1 | Đã gộp #33 (2026-12-09 10:40) |
| R-P1-7 | P1 | C | `export` chỉ chặn ổ hệ thống; chặn cả ổ đang chụp VSS (Documents chuyển sang D:) | TON-DONG (review P1-11) | agent | C-1 | Đã gộp #33 (2026-12-09 10:40) |
| R-P1-8 | P1 | C | Ctrl+C khi `receive` bỏ qua Drop luật tường lửa: bắt Ctrl+C (crate `ctrlc`, không `unsafe`), dọn luật | TON-DONG (review P1-11) | agent | C-1 | Đã gộp #33 (2026-12-09 10:40) |
| R-P1-9 | P1 | C | `receive`: kiểm chỗ trống trước khi nhận (cần gấp đôi vì gói cùng ổ), dọn `incoming\<id>` sau khi xong | TON-DONG (review P1-11) | agent | C-1 | Review #33; xong một phần: dọn incoming có, kiểm chỗ trống trước khi nhận chưa. Phần transport: Review #43 (T-2: `Msg::Open.total_bytes: Option<u64>`, `NetSender::total_bytes`, `NetReceiver::set_space_check`/`space_check` cần 2 × cỡ gói; tương thích ngược, không tăng VERSION; CI đang chạy); phần `tos-cli` (đặt `total_bytes` ở `send`, gọi `set_space_check` với `tos_win::disk::free_bytes_of`) nối sau ở C-2b |
| R-P1-10 | P1 | C | Lỗi đọc file trên máy cũ sau ghép đôi bị coi là mất kết nối (thử lại 10 phút): phân biệt lỗi đọc cục bộ với lỗi mạng | TON-DONG (review P1-11) | agent | C-1 | Đã gộp #33 (2026-12-09 10:40) |
| R-P1-11 | P1 | C | `report --package` kiểm mã gói (`check_package_id`) | TON-DONG (review P1-11) | agent | C-1 | Đã gộp #33 (2026-12-09 10:40) |
| R-P1-12 | P1 | C | `--to` nhận IPv6 trần (`fe80::1`, `[fe80::1]:47820`) | TON-DONG (review P1-11) | agent | C-1 | Đã gộp #33 (2026-12-09 10:40) |
| R-P1-13 | P1 | C | Test thiếu: ngắt giữa lúc áp rồi chạy lại; nguồn/đích khác SID (đổi SID trong ACL); từ chối mã ghép | TON-DONG (review P1-11) | agent | C-1 | Đã gộp #33 (2026-12-09 10:40) |
| R-P1-14 | P1 | W2 rồi C | Applier mở từng cấp theo handle (hết TOCTOU, bỏ `shortcut:` ở `applier.rs`): W2 thêm hàm mở từng cấp với `FILE_FLAG_OPEN_REPARSE_POINT` trả handle; C dùng ở vòng 2 | TON-DONG; `applier.rs:8` | agent | W2-1, C-2 | Review #34 (phần W2: `nofollow.rs`, CI xanh); W2-2 Review #41 (CI đang chạy): `remove_beneath`, `rename_no_replace_beneath`, `stat_beneath`, `split_volume` trong `nofollow.rs`; phần C = C-2b (chờ W2-2 gộp) |
| R-P1-15 | P1 | M, W2, C | Hồ sơ do `CreateProfile` tạo không vào journal nên `rollback` không xóa: cần `JournalAction::ProfileCreated` + `DeleteProfileW` | TON-DONG (review P1-11); #15 | quyết định (ADR 0009) rồi agent | M-1 (ADR), M-2, W2-2, C-2 | ADR #31 đã gộp (duyệt); M-2 Review #36 (CI chưa có kết quả); W2-2 Review #41 (CI đang chạy: `create_profile_ex` trả `Created{path,dir_id}`/`Existed`, `delete_profile` 6 bước, `profiles_directory`, `locked_by`, `known_folders_in_onedrive`; test admin `create_and_delete_profile_as_admin` chưa chạy); C-2a Đã giao (khung: `start` bốn bước với `ProfileOps` giả, rollback ProfileCreated sau cùng, đọc journal mới); C-2b (xóa hồ sơ thật, bỏ `ProfileLeftInPlace`) chờ W2-2 gộp |
| R-P1-16 | P1 | M | ADR 0002 ghi thêm: tiến trình bị giết thì snapshot VSS (COM) còn khoảng 361 giây rồi tự mất (ngoài làn, ghi rõ trong PR) | TON-DONG | agent | M-1 | Xong (#31 đã gộp 2026-12-09) |
| R-P1-17 | P1 | T | `net/mod.rs:324` lỗi phiên bị bỏ qua im lặng: báo qua callback/kênh sự kiện để C chuyển lên GUI | `shortcut:` ở `net/mod.rs`; ADR 0004 | agent | T-2 | Review #43 (`NetReceiver::on_event(SessionEvent)`: TlsFailed, TimedOut, ConnectionLost, PeerCancelled, Declined, Refused, Protocol, Other; không đặt handler thì `tracing::warn!`; `NetSender` không nuốt lỗi; CI đang chạy); phần C (nhận SessionEvent) = C-2b |
| R-P1-18 | P1 | W | ADR 0002 "Việc sau": đường dự phòng WMI, chép `NTUSER.DAT` user khác từ snapshot, cảnh báo file OneDrive chờ tải, tiến độ VSS lên GUI. Không tiêu chí P1 nào cần | ADR 0002 | Hoãn sang P4-12 (người dùng quyết 2026-12-09) | Lead | Xong |
| R-P1-19 | P1 | — | Xác nhận T0-2, T0-5 hoãn tới P6-8 (Win10) không tính vào P1 | TON-DONG | Bỏ Win10, chỉ làm khi người dùng cần (quyết định 2026-12-09) | Lead | Xong |
| R-P2-1 | P2 | W1 | P2-5 hình nền/theme, P2-6 vùng/ngôn ngữ/bộ gõ, P2-7 gói điện năng, P2-8 font, P2-9 hosts/proxy (mỗi loại một file, theo mẫu `env.rs`/`wifi.rs`, quy ước `settings/mod.rs`) | KE-HOACH P2 | agent (Codex hợp, Claude duyệt) | W1-1 | Review (#38) |
| R-P2-2 | P2 | W1 | Hoàn tác biến môi trường của user hiện ghi vào HKCU của tiến trình đang chạy: phải theo `JournalEntry::user` (hive của SID đích) | #18 review; TIEN-DO | agent | W1-1 | Review (#38) |
| R-P2-3 | P2 | W1 | `exclusion_patterns` của P2-14 trộn đường dẫn gốc hồ sơ với gốc ổ: tách hai loại | #18 review | agent | W1-1 | Review (#38) |
| R-P2-4 | P2 | W1 | `wifi.rs:163` thay bộ đọc XML tự viết (`shortcut:`) bằng parser XML thật | `wifi.rs` | agent | W1-1 | Review (#38) |
| R-P2-5 | P2 | W2 | `wlanapi.dll` liên kết trực tiếp: dùng delay-load để exe vẫn chạy trên Windows Server không có WLAN | #18 | agent | W2-1 | Review #34 (nạp động `wlanapi.dll`, CI xanh) |
| R-P2-6 | P2 | W1 | P2-2 máy in mạng, P2-3 ổ mạng map, P2-10 VPN (rasphone.pbk): chạy phiên user | KE-HOACH P2 | agent (Codex hợp) | W1-2 | Chưa giao |
| R-P2-7 | P2 | W1 | P2-11 chứng chỉ PFX và P2-13 Credential Manager (DPAPI, khóa riêng): Claude tự viết; hết chặn vì DACL journal đã gộp (#29) | KE-HOACH P2; ADR 0008 mục 6 | agent (Claude, không giao Codex) | W1-3 | Chưa giao |
| R-P2-8 | P2 | C | Nối P2-1 (Wi-Fi), P2-4 (env hệ thống), P2-12 (devconfig) vào `tos-cli`: collector trong `source::prepare`, bảng applier cho import và `rollback` (hiện chỉ `FileApplier`), báo cáo | TIEN-DO "chưa nối vào tos-cli"; `target.rs:317,442` | agent | C-1 (PR thứ hai) | Review #35 (CI chưa có kết quả, CONFLICTING, đang rebase) |
| R-P2-9 | P2 | C | Nối P2-14 (cloud) vào `source::prepare`, env của user (sau R-P2-2), P2-5..P2-9 (sau R-P2-1) | #18; TIEN-DO | agent | C-2b | Chờ #38 gộp (C-2b); chưa giao |
| R-P2-10 | P2 | C | Nối P2-2, P2-3, P2-10, P2-11, P2-13 (mục phiên user) | KE-HOACH P2 | agent; R-P2-11 đã quyết (a), mục User làm tay, ngoại lệ applier trong danh sách cho phép (ứng viên devconfig) | C-3 | Chưa giao |
| R-P2-11 | P2 | — | Quyết định: `tos-cli` chạy admin thì áp mục `RunContext::User` thế nào (ADR 0007 giao `UserTask` cho GUI/phiên user; CLI không có phiên user). Chọn: (a) CLI chỉ áp mục máy, mục user thành việc làm tay; (b) lệnh con chạy lại bằng chính user; (c) chờ GUI | ADR 0007; `tos-ipc` `UserOp` | quyết định | Lead | Đã quyết (a); cài ở #35 (Review, đang rebase) |
| R-P2-12 | P2 | — | Thử máy thật các loại P2: ghi HKLM env, ghi/hoàn tác hồ sơ Wi-Fi, hive user chưa đăng nhập, ACL `.ssh` sau đổi SID, dò OneDrive/DriveFS/Dropbox, rồi từng loại mới. TON-DONG chưa có dòng `T2-x` | #18 "Chưa thử trên máy thật" | máy thật | Người dùng (lead thêm `T2-x`) | Hoãn — lượt VM |
| R-P2-13 | P2 | — | ADR 0008 còn ghi "đề xuất": đổi thành "đã duyệt" (hàm mô tả lỗi serde dùng chung: lead đã quyết không thêm) | ADR 0008; TIEN-DO "Cần lead quyết" | Đã duyệt 2026-12-09 | Lead | Xong |
| R-P3-1 | P3 | U | P3-7: Playwright trên chế độ mock; kiểm bàn phím, ARIA/axe, High Contrast (`forcedColors: active`), chụp ảnh High Contrast (thiếu ở #25) | KE-HOACH P3-7; #25 | agent | U-1 | Review #37 (CI `rust` đang chạy; Playwright chưa vào CI) |
| R-P3-2 | P3 | U | `PROTOCOL = 1` khai trong màn Chào mừng: chuyển vào `src/ipc`; thu hẹp `core:default`; ghi bên thứ ba (lucide ISC) và `tauri build` (`custom-protocol`) vào README | #20; ADR 0005 review | agent | U-1 | Review #37 (CI `rust` đang chạy) |
| R-P3-3 | P3 | W2 | Mô-đun pipe thật trong `tos-win` từ spike P0-5: pipe server với SDDL, kiểm client, khởi động agent bằng UAC (`ShellExecuteEx runas`), `--no-elevate` cho test | ADR 0003 "Hệ quả"; KE-HOACH P3-6 | agent | W2-1 | Review #34 (CI xanh); UAC chưa thử tay (T0-3/T0-4) |
| R-P3-4 | P3 | C | `tos-agent` thật (hiện chỉ `println!`): vòng lặp pipe nhận `Request` của `tos-ipc`, chạy `tos-core`, phát `Event`; `ReserveBackup`/`JournalRecord`/`UserTask` theo ADR 0007 | ADR 0007 "Chưa làm"; `tos-agent/src/main.rs` | agent | C-2a (vòng lặp, lệnh); C-2b (nối T-2, W2-2) | C-2a Đã giao (2026-12-09 11:20, phiên `local_f8c3b63d-84ea-41ab-b096-7240f246cc24`); C-2b chờ W2-2, T-2, #38 gộp |
| R-P3-5 | P3 | U | P3-6: nối GUI với agent thật (backend Tauri khởi động agent qua UAC một lần, `src/ipc` chọn backend trong Tauri, hộp chọn thư mục ổ rời, `IpcJournal`) | KE-HOACH P3-6; ADR 0007; #20 | agent | U-2 (sau R-P3-3, R-P3-4) | Chưa giao |
| R-P3-6 | P3 | M | ADR 0009 (chỉ viết ADR, lead duyệt rồi mới đổi mã): `Request::Preflight` + `Check` (đề xuất của #19), lệnh hủy ghép đôi (#20), dung lượng trống máy đích cho màn Chọn (#22), `JournalAction::ProfileCreated` (R-P1-15) | #19, #20, #22 mục "đề xuất"; TON-DONG | quyết định (lead duyệt) | M-1 | Xong (#31 đã gộp, người dùng duyệt 2026-12-09) |
| R-P3-7 | P3 | M, C, U | Cài ADR 0009 sau khi duyệt: M đổi `tos-model`/`tos-ipc`/schema; C trả `Check` thật từ planner; U bỏ `kiem-tra/mock.json`, thêm nút hủy ghép và dung lượng trống | #19, #20, #22 | agent | M-2, C-2, U-2 | M-2 Review #36, CI chưa có kết quả (kiểu `tos-model`/`tos-ipc`/schema); W2-2 Review #41 (hàm Win32: `locked_by`, `known_folders_in_onedrive`, `volume_of`, `free_bytes_of`), T-2 Review #43 (`Msg::Cancel`, `CancelHandle`, `NetSink::cancel`; CI đang chạy); C-2a Đã giao (Preflight/TargetInfo/CancelPair mức agent, `start` chặn theo `Check`); C-2b chờ W2-2, T-2, #38 gộp; U-2 chưa giao |
| R-P3-8 | P3 | — | Quyết định: có hiện cảnh báo gói chưa mã hóa khi máy mới nhập gói từ ổ rời? Hiện không, đúng chữ ADR 0008 mục 5 | #25; TIEN-DO | Không hiện, giữ ADR 0008 mục 5 (quyết định 2026-12-09) | Lead | Xong |
| R-P3-9 | P3 | — | Thử `npm run tauri dev` trên Win11: màu nhấn/trong suốt/High Contrast đổi khi app đang mở (P3-1), UAC một lần (P3-6), 6 màn trong cửa sổ Tauri thật; Narrator/NVDA thật (tiêu chí P3-7) | #17, #20, #25 "chưa thử trong cửa sổ Tauri thật"; KE-HOACH P3-7 | máy thật | Người dùng (lead thêm `T3-x`) | Hoãn — lượt VM |

### Lượt chạy VM/máy thật (gom, hoãn)

Người dùng quyết 2026-12-09: máy hiện không đủ tài nguyên, nên mọi hạng mục cần VM Hyper-V hoặc máy thật gom chạy **một lượt sau**; không để chúng chặn việc agent.
- Gồm: R-P1-1 (P1-12 E2E, T1-1..T1-6), R-P1-2 (T0-1, T0-3, T0-4, T0-6, T0-7, T0-8), R-P2-12 (T2-x), R-P3-9 (T3-x, Narrator/NVDA, Tauri thật), `Run-E2E.ps1` (R-P1-5), UAC của W2-1 (T0-3/T0-4), collector/applier thật qua tos-cli (#35).
- Điều kiện trước: (1) T0-7 dựng testlab (`testlab/New-Lab.ps1`) và T0-8; (2) build release `tos-cli` (và `tos-agent`, GUI nếu thử R-P3-9); (3) gộp #32 (có `Run-E2E.ps1`, đã siết kiểm chủ sở hữu file: file của user cũ phải do user mới sở hữu ở máy đích) và #35; (4) lead thêm dòng T1-7, T1-8, T2-x, T3-x vào `TON-DONG.md`; (5) `Run-E2E.ps1` chạy trên host (đã đồng ý), cần chuyển VHDX và ngắt mạng.
- T0-2, T0-5 ngoài phạm vi: người dùng chỉ làm Win11 (quyết định 2026-12-09).

### Kế hoạch giao (khối = một phiên)

| Khối | Phiên | Làn / thư mục | ID | Vòng |
|---|---|---|---|---|
| C-2a | phiên cũ `local_f8c3b63d-84ea-41ab-b096-7240f246cc24` (Đã giao 2026-12-09 11:20) | C: `crates/tos-core`, `tos-agent`, `tos-cli` | R-P3-4 (vòng lặp agent), R-P3-7 (phần C: Check, Preflight, TargetInfo, CancelPair mức agent), R-P1-15 (khung), journal đọc mới | 2. Không phụ thuộc PR chưa gộp |
| C-2b | cùng phiên C | như C-2a | R-P1-14 (phần C), R-P1-15 (xóa hồ sơ thật), R-P1-9 (phần cli), R-P1-17 (nhận SessionEvent), R-P2-9, mã Check `locked_files`/`onedrive`(b) | 2. Giao SAU khi W2-2, T-2, #38 gộp |
| C-1 | phiên cũ `local_f8c3b63d-84ea-41ab-b096-7240f246cc24` | C: `crates/tos-core`, `tos-agent`, `tos-cli` | R-P1-6..13, R-P2-8 | 1 (hai PR liên tiếp). PR 1 = #33 (R-P1-6..13, đã gộp); PR 2 = #35 (R-P2-8, R-P2-11, Review) |
| W1-1 | phiên mới `local_76239370-6c4e-4c39-8255-f7081a6d542e` (đã chạy) | W1: `crates/tos-win/src/settings/` | R-P2-1..4 | 1 |
| W2-1 | phiên cũ `local_26d19edf-ba2c-4cd2-82c0-85d165b5954c` | W2: `crates/tos-win/` trừ `settings/` | R-P3-3, R-P1-14, R-P2-5 | 1. PR #34 (Review) |
| M-1 | phiên cũ `local_bcc775dc-3e84-4349-b74a-f7d639e3a0fb` | M: `docs/adr/` | R-P3-6, R-P1-16 | 1 (chỉ ADR); M-2 cài mã |
| U-1 | phiên cũ `local_1ee1c949-3c98-4ba5-913a-9953a7114bba` | U: `apps/gui/` | R-P3-1, R-P3-2 | 1. PR #37 (Review) |
| Q-1 | phiên mới `local_07707403-f512-4a96-b68e-c4a6ccb56d83` (đã chạy; phiên P0-9 chạy ở checkout chính, không có worktree) | Q: `testlab/`, `.github/` | R-P1-3..5 | 1 |
| vòng 2 | W1-2 (R-P2-6); W2-2 (`DeleteProfileW`, mở handle còn lại; Đã giao vòng 2, phiên `local_26d19edf-ba2c-4cd2-82c0-85d165b5954c`); M-2 (cài ADR 0009); C-2 (R-P1-14, R-P1-15, R-P2-9, R-P3-4, R-P3-7); T-2 (R-P1-17, hủy ghép đôi ADR 0009, R-P1-9 phần transport; Đã giao vòng 2, phiên cũ `local_b5211b3b-2da9-422e-bc45-221d3275a4c0`); U-2 (R-P3-5, R-P3-7); Q-2 (job Playwright vào CI sau khi U-1 gộp) | | | giao khi vòng 1 gộp |
| vòng 3 | W1-3 (R-P2-7, Claude); C-3 (R-P2-10; không còn bị chặn bởi R-P2-11 đã quyết (a); phần còn lại gộp vào C-1 PR 2 hoặc chờ các loại cài đặt user của W1-2/W1-3) | | | |

## Nhật ký phiên

### 2026-12-09 · lead · quyết định của người dùng
- R-P1-18: việc sau của ADR 0002 hoãn sang P4 (task mới P4-12). R-P1-19: chỉ Windows 11, Win10 (P6-8, T0-2, T0-5) ngoài phạm vi, làm khi người dùng cần. R-P2-13: ADR 0008 đã duyệt. R-P3-8: không cảnh báo khi nhập gói từ ổ rời.
- Đã gộp #46 (869ca65). Làn W (W1) nhận phần W của ADR 0010 (font/hình nền sang luồng).

### 2026-12-09 12:10 · PM · tong-hop
- Đối chiếu GitHub: #38, #39, #40, #41, #42, #43 đã gộp (main 77aed46); P2-5..P2-9 chuyển Xong (36/69, 52,2%). Mở: #44, #45, #46 (CI `rust` đang chạy, còn lại xanh).
- Theo đề xuất phiên làn C: R-P1-15, R-P3-4, R-P3-7 là Review (#44/#45); sau khi gộp chỉ "Xong một phần" vì còn C-2b (delete_profile thật, FileApplier nofollow, nối Cancel/SessionEvent, nối P2-5..P2-9). Các dòng bảng R-… phía trên còn ghi trạng thái cũ cho #34/#36/#38/#41/#43: coi #38, #41, #42, #43, #36, #34 là đã gộp. Dọn đĩa ~35 GB (lời tự khai).
- Việc tiếp: C-2b; sau #46 giao C/W/U phần ADR 0010 (W chuyển font/hình nền sang luồng); W1-2 (P2-2, P2-3, P2-10); U-2 (P3-6); Q-2 (Playwright vào CI); W1-3 (P2-11, P2-13). VM/máy thật hoãn một lượt.

(Mục mới nhất ở trên cùng)

### 2026-12-09 11:50 · lane-m-adr8-che-debug (phiên nhận việc từ `local_df616f8c-48d4-4574-b18f-d5af1e00e301`) · làn M · M-4 (cài ADR 0010 phần M)
- Nhánh/PR: `lane/m-adr-0010-cai` (rebase lên main 1d4f55c sau khi #38 gộp) · #46 (mở, MERGEABLE, CI đang chạy lúc ghi). #40 đã gộp 42fef64.
- Đã làm: ADR 0010 chuyển "đã duyệt". tos-model: `SettingItem.streams`, `SettingStream`, `MAX_SETTING_PAYLOAD` 64 KiB, `MAX_SETTING_STREAMS` 16, `SCHEMA_VERSION` 2 (MIN 1), `ApplyContext.manifest_version`. tos-package: validate bản 1..=2, writer/reader luồng cài đặt (writer chỉ ghi bản 2, index không đổi). tos-ipc: `UserOp::Apply.stream_files` + `StreamFile`. Schema manifest/ipc-frame tạo lại. Test mới: `tos-model/tests/adr0010.rs`, `tos-package/src/setting_tests.rs`, `tos-ipc/tests/adr0010.rs`. Sửa cơ học ngoài làn: `streams: vec![]` ở tos-win (9 file), tos-cli, tos-core/report.rs; `..Default::default()` ở tos-core/applier_tests.rs.
- Kiểm tra: theo CI: chưa có kết quả (đang chạy). Tự khai: fmt, clippy -D warnings, test, build xanh trên máy sau rebase.
- Còn lại / chặn: làn W, C, U như mục "Cần lead chú ý"; không bị chặn.
- Cần lead: gộp #46 khi CI xanh; lưu ý rủi ro payload font/hình nền > 64 KiB (không nối hai collector trước khi W chuyển sang luồng).

### 2026-12-09 11:30 · T-2 (phiên `local_b5211b3b-2da9-422e-bc45-221d3275a4c0`, giao từ `local_df616f8c-48d4-4574-b18f-d5af1e00e301`) · làn T · R-P1-17, ADR 0009 mục 2 (phần T), R-P1-9 (phần T)
- Nhánh/PR: `lane/t-huy-ghep-doi` (commit 920517d) · #43 (mở, MERGEABLE, CI đang chạy lúc ghi: testlab xanh, rust/gui/p0-4/p0-5/p0-6 chưa xong).
- Đã làm (tự khai, chỉ `crates/tos-transport/` và một dòng `Cargo.lock`): R-P1-17 `NetReceiver::on_event(SessionEvent)` báo mọi phiên lỗi mà `serve` vẫn chờ (TlsFailed, TimedOut, ConnectionLost, PeerCancelled, Declined, Refused, Protocol, Other; cờ `peer` phân biệt máy lạ/máy đang ghép; không handler thì `tracing::warn!`), `NetSender` không nuốt lỗi, thêm `EventKind::of`. ADR 0009 mục 2: `Msg::Cancel{reason}` gửi ở mọi bước, hai chiều; `CancelHandle` hủy `serve`/`connect`/`put` từ luồng khác và đóng cổng nghe; `confirm` false thì gửi `cancel`; luồng đọc trong lúc so mã; `NetSink::cancel`, `discover_with`; phân biệt `PeerCancelled` với `ConnectionLost`. R-P1-9 hướng (a): `Msg::Open.total_bytes: Option<u64>`, `NetSender::total_bytes`, `NetReceiver::set_space_check`/`space_check` (2 × cỡ gói), không tăng VERSION.
- Kiểm tra: fmt/clippy/test/build — theo CI: chưa có kết quả đầy đủ (tự khai: 4 lệnh ở gốc xanh; `tos-transport` 30 test đạt, 1 bỏ qua; test mạng lặp 8 lần không lỗi; thử làm hỏng mã có chủ đích, test bắt được).
- Còn lại / chặn: làn C nối `total_bytes`, `set_space_check`, `CancelHandle`/`Unpaired`, dừng `send` khi `PeerCancelled` (C-2b); `discover_with` chưa test; thử hai máy thật gom vào lượt VM. Không bị chặn.
- Cần lead: bốn điểm trong "T-2 chờ lead (#43)". Sự cố quy trình: lệnh tạo nhánh đầu chạy nhầm ở checkout chính vì worktree cũ bị dọn; đã khôi phục, ghi ở mục đó.

### 2026-12-09 11:30 · W2-2 (worktree `lane-w-p1-dd7c38`, phiên `local_26d19edf-ba2c-4cd2-82c0-85d165b5954c`) · làn W2 · R-P1-15, R-P1-14, R-P3-7 (phần W)
- Nhánh/PR: `lane/w-profile-delete` · #41 (mở, CI đang chạy lúc ghi: testlab xanh, rust/gui/p0-4/p0-5/p0-6 chưa xong). #34 (W2-1) đã gộp.
- Đã làm (tự khai, chỉ `crates/tos-win/` ngoài `settings/`): `profile.rs` (`create_profile_ex` -> `ProfileCreate{Created{path,dir_id},Existed{path}}`, giữ `create_profile` cũ; `profile_state`; `delete_profile` 6 bước theo ADR 0009 mục 4; `profiles_directory`; `dir_id_of`; `known_folders_in_onedrive`); `locks.rs` mới (`locked_by` qua Restart Manager); `disk.rs` (`volume_of`, `free_bytes_of`); `nofollow.rs` (`remove_beneath`, `rename_no_replace_beneath`, `stat_beneath`, `split_volume`). Ngoài làn: `Cargo.toml` thêm feature RestartManager và `tracing`.
- Kiểm tra: theo CI: chưa có kết quả đầy đủ (tự khai máy dev không admin: fmt, clippy -D warnings, test tos-win 83 passed/10 ignored, build đều đạt). Test admin chưa chạy.
- Còn lại / chặn: chờ CI và gộp; C-2 dùng `create_profile_ex`/`delete_profile`/hàm nofollow, Preflight/TargetInfo dùng `locked_by`, `known_folders_in_onedrive`, `volume_of`, `free_bytes_of`. Không bị chặn.
- Cần lead: ba điểm trong "W2-2 chờ lead (#41)".

### 2026-12-09 11:25 · lane-m-adr8-che-debug (phiên nhận việc từ `local_df616f8c-48d4-4574-b18f-d5af1e00e301`) · làn M · M-3 (ADR 0010)
- Nhánh/PR: `lane/m-adr-0010` · #40 (mở, CI đang chạy lúc ghi: rust queued, p0-4/p0-6/gui/testlab đang chạy, p0-5 queued). #36 (M-2) đã gộp 4c6699f.
- Đã làm (tự khai): `docs/adr/0010-luong-du-lieu-cho-cai-dat.md` (đề xuất): `SettingItem.streams: Vec<SettingStream{name,size,source}>`, payload chỉ metadata (trần 64 KiB), `SCHEMA_VERSION` 1→2, `ApplyContext.manifest_version`; `tos-package` giữ định dạng index (`Segment.stream = Some(tên)`); kiểm quyền đọc bằng token GUI + AccessCheck; applier ghi theo dòng giữ quy tắc ghi trước; `setting_space` làn W; `UserOp::Apply.stream_files`. Codex read-only phản biện 13 điểm, đã đưa cả 13 vào ADR.
- Kiểm tra: theo CI: chưa có kết quả (tự khai: fmt/clippy/test/build xanh, không đổi mã).
- Còn lại / chặn: chờ CI, chờ duyệt; vòng cài M, rồi C và W, rồi U. Không bị chặn.
- Cần lead: duyệt ADR 0010 (xem mục "Cần lead chú ý").

### 2026-12-09 11:20 · PM · ra-soat-ton-dong (lập kế hoạch giao C-2)
- Chia C-2 thành C-2a (giao ngay, không chờ PR chưa gộp) và C-2b (chờ W2-2, T-2, #38 gộp). Cập nhật R-P3-4, R-P3-7, R-P1-15, R-P1-14, R-P2-9 và bảng "Kế hoạch giao". Lời giao soạn theo ADR 0009 "Việc cài đặt" phần C, trên `origin/main` 094db70.

### 2026-12-09 11:03 · W1-1 (phiên con của `local_df616f8c-48d4-4574-b18f-d5af1e00e301`) · làn W · P2-5..P2-9, R-P2-2, R-P2-3, R-P2-4
- Nhánh/PR: `lane/w-p2-round2` · #38 (mở, MERGEABLE, CI `rust` đang chạy). Đã gộp origin/main 1d31c03.
- Đã làm (tự khai): P2-5 personalization.rs; P2-6 regional.rs; P2-7 power.rs; P2-8 font.rs; P2-9 hosts.rs và proxy.rs; helper common.rs, hive.rs. R-P2-2 hoàn tác biến user ghi hive SID đích; R-P2-3 `CloudExclusions { profile, drive }` + `patterns_for(&PathRoot)`; R-P2-4 wifi.rs dùng roxmltree. Một lượt rà soát độc lập: 13 phát hiện, điểm nặng/vừa đã sửa kèm test.
- Kiểm tra: theo CI: chưa xong (đang chạy). Tự khai: fmt, clippy -D warnings, test, build xanh; tos-win 143 đạt, 9 bỏ qua; không để lại khóa HKCU\Software\TransferOS-test.
- Còn lại / chặn: chưa thử máy thật (xem Bảng task P2-5..P2-9); hoàn tác để lại khóa registry và thư mục rỗng; chưa chuyển theme, system locale; làn C cần nối vào tos-cli.
- Cần lead: xem "W1-1 chờ lead (#38)".

### 2026-12-09 11:02 · Q-1 (musing-benz-77cd02) · làn Q · R-P1-3, R-P1-4, R-P1-5
- Nhánh/PR: `lane/q-ci-testlab` (71a12e0, rebase trên main có #33, #34) · #32 (mở, MERGEABLE). CI 71a12e0 lúc 11:02: `testlab` và `spikes (p0-5-agent-pipe)` xanh; `rust`, `gui`, `spikes (p0-4-vss)`, `spikes (p0-6-transport)` đang chạy. Chưa xác nhận xanh.
- Đã làm (tự khai): giải xung đột `ci.yml` (giữ `vss_ firewall_` của #33 và các job spikes/gui/testlab); Run-E2E T1-2d chụp `received.jsonl` lúc đang nhận và kiểm incoming đã dọn (receive dọn sau khi áp, #33); áp 3 quyết định lead: giữ spike p0-6 và job CI, siết kiểm chủ sở hữu ở dòng acl (file user cũ phải thuộc user mới; Administrators/SYSTEM/TrustedInstaller giữ nguyên; seed ghi owner từng file, thêm `admin-owned.txt`, seed cần quyền admin; Test-Scripts thêm 2 ca đổi chủ sai, FAIL đúng 8 mục), `Run-E2E` chạy trên host (README và mô tả PR ghi chưa chạy, gom lượt VM). Mô tả PR đã cập nhật.
- Kiểm tra: theo CI: xem trên. Tự khai: fmt/clippy -D warnings/test/build xanh trên máy dev sau rebase; ParseFile 6 script trên PowerShell 5.1 và 7 0 lỗi, BOM/CRLF đúng; chạy thử verify trên thư mục tạm, quy tắc chủ sở hữu đúng.
- Còn lại / chặn: không chặn. Chờ VM (lượt gom sau): Run-E2E T1-1..T1-5, Test-Scripts trong VM (T0-8), New-Lab trên host bản địa hóa.
- Cần lead: thêm dòng T1-7, T1-8, T2-1..T2-5, T3-1..T3-2 vào `TON-DONG.md` (nội dung ở mô tả #32); gộp #32 khi CI xanh.

### 2026-12-09 11:00 · PM · quyết định người dùng
- #32: giữ `spikes/p0-6-transport` và job CI (dọn ở Phase 6); siết kiểm chủ sở hữu file trong verify; đồng ý `Run-E2E.ps1` chạy trên host. Phiên Q-1 đã được nhắn sửa trước khi gộp.
- Mọi hạng mục cần VM/máy thật (R-P1-1, R-P1-2, R-P2-12, R-P3-9, T0-x, T1-x, P1-12) đổi thành "Hoãn — lượt VM", gom một lượt sau; không chặn agent. Thêm tiểu mục "Lượt chạy VM/máy thật" kèm điều kiện trước.

### 2026-12-09 10:48 · P3-5 rồi P3-7 / U-1 (`local_1ee1c949-3c98-4ba5-913a-9953a7114bba`, worktree `sad-cartwright-ba20e2`) · làn U · P3-7, R-P3-1, R-P3-2
- Nhánh/PR: `lane/u-p3-7-playwright` (rebase trên `ec47eb3`, có trên origin) · #37 (mở, MERGEABLE, CI `rust` IN_PROGRESS lúc ghi; chưa có job `gui` vì #32 chưa gộp)
- Đã làm (tự khai): Playwright trên backend giả ở `apps/gui/e2e`: 4 luồng (nguồn, đích, ổ rời chép ra, nhận vào) đi tới Hoàn tác; cảnh báo gói chưa mã hóa đúng 4 ca; axe không lỗi serious/critical trên 12 điểm dừng, sáng và tối; Tab tới mọi điều khiển, vòng focus; Enter/Space/Esc, sheet đóng bằng Esc trả focus; mã ghép đôi sr-only; High Contrast `forcedColors`; script `test:e2e`; 12 ảnh `docs/screenshots/hc-*.png`. Sửa lỗi axe: `--text-3` đạt 4.5:1; nút ứng dụng màn Chọn mang tên bằng chữ hiển thị (WCAG 2.5.3). R-P3-2: PROTOCOL vào `src/ipc/core.ts`, `npm test` so với `tos_ipc::PROTOCOL_VERSION`; capabilities `core:default` → `core:window:default` + `core:event:default`; README: cài trình duyệt Playwright, phát hành bằng `tauri build`, file ghi công sinh khi đóng gói.
- Kiểm tra: theo CI: `rust` chưa xong; Playwright chưa có trong CI. Tự khai: npm build xanh, npm test 13/13, test:e2e 14 passed (2.9m); fmt/clippy -D warnings/cargo test 173 passed/build xanh; clippy `src-tauri` xanh; `tauri dev` chạy `tos.exe` không lỗi quyền (chưa bấm thử từng nút trong cửa sổ thật).
- Còn lại / chặn: Q-2 thêm Playwright vào job `gui` sau #32; P3-6 chưa làm theo chỉ đạo (U-2). Không bị chặn.
- Cần lead: gộp #37; khóa `vi.json` `select.details` bị xóa có thể xung đột với PR khác. Trước đó trong phiên: P3-5 gộp (#19).

### 2026-12-09 10:46 · PM · tong-hop
- Đồng bộ với GitHub: #28, #31, #33 đã gộp; PR mở #32 (CI 6/6 xanh, CONFLICTING), #34 (CI xanh), #35 (CI chưa có kết quả, CONFLICTING), #36 (M-2, CI chưa có kết quả). R-P1-16 và R-P3-6 chuyển Xong (#31). Phiên W1 `local_76239370-...` chưa mở PR.

### 2026-12-09 10:43 · lane-m-adr8-che-debug · làn M · M-2 (R-P3-7 phần M, R-P1-15 phần kiểu)
- Nhánh/PR: `lane/m-adr-0009-cai` · #36 (mở, CI `rust` IN_PROGRESS lúc ghi). #31 đã gộp.
- Đã làm (tự khai): ADR 0009 đổi trạng thái "đã duyệt". tos-model: Preflight, Check, CheckSeverity, CheckCode (14 mã), `JournalAction::ProfileCreated { sid, path, dir_id }` + Debug. tos-ipc: Call::Preflight/CancelPair/TargetInfo, Reply::Preflight/TargetInfo, TargetInfo, DriveSpace, Event::Unpaired, UnpairReason. PROTOCOL_VERSION và SCHEMA_VERSION giữ 1; tạo lại `docs/schema/ipc-frame.schema.json`. Test `crates/tos-ipc/tests/adr0009.rs`.
- Kiểm tra: theo CI: chưa xong. Tự khai: fmt, clippy -D warnings, test, build xanh.
- Còn lại / chặn: chờ CI xanh rồi gộp. Việc vòng 2: C-2 (planner trả Check thật, sửa `FileJournal::open` báo lỗi khi dòng JSON đầy đủ không giải mã được), W2-2 (DeleteProfileW), T, U-2 (bỏ mock, nút hủy ghép, dung lượng trống).
- Cần lead: gộp #36 khi CI xanh; giao C-2, W2-2, U-2.

### 2026-12-09 10:42 · C-1 vòng 1 PR 2 (worktree `modest-proskuriakova-71cf82`) · làn C · R-P2-8, R-P2-11
- Nhánh/PR: `lane/c-p2-noi-cli` (xếp chồng lên `lane/c-p1-con-sot`) · #35 (mở, CONFLICTING/DIRTY, statusCheckRollup rỗng lúc ghi). #33 đã gộp 03:40Z (phiên báo còn mở).
- Đã làm (tự khai): source::prepare chạy WifiCollector, EnvCollector (system, users), DevConfigCollector (đọc từ bản chụp VSS), lỗi collector chỉ cảnh báo; scan báo số mục cài đặt và số mục thành việc làm tay. Máy mới: mục Admin qua WifiApplier/EnvApplier theo can_apply, journal ghi trước; mục User không gọi applier, `ItemStatus::Manual` + `ManualTask` tiếng Việt, gom theo (loại, tài khoản), không payload (ADR 0008); danh sách cho phép: file/thư mục dưới gốc Profile(SID) (devconfig). Env user làm tay tới khi R-P2-2. In "Việc cần làm tay" cuối lệnh và ở `tos-cli report`; report.json/html có `manual_tasks`; rollback dùng chung bảng applier, bỏ qua mục Manual. Chỉ sửa `crates/tos-cli`.
- Kiểm tra: theo CI: chưa có. Tự khai (máy dev, không admin): fmt, clippy -D warnings, test, build xanh; tos-cli 8 test đơn vị + 13 tích hợp đạt, 2 test admin ignored; test mới `user_settings_become_manual_tasks`, `user_items_are_manual_except_profile_files`, `manual_tasks_group_names_without_payload`.
- Còn lại / chặn: rebase lên origin/main (#33 đã gộp); collector/applier thật chưa chạy qua tos-cli trên máy thật (E2E testlab); chưa nối `cloud.rs` (chờ tách `exclusion_patterns`) và env user (chờ R-P2-2).
- Cần lead: gộp #35 sau khi CI xanh.

### 2026-12-09 10:32 · W2-1 (worktree `lane-w-p1-dd7c38`) · làn W2 · R-P3-3, R-P1-14, R-P2-5
- Nhánh/PR: `lane/w-pipe-handles` (790038a) · #34 (mở, MERGEABLE, CI `rust` đang chạy lúc ghi)
- Đã làm (tự khai): R-P3-3 `tos-win/src/pipe.rs` từ spike P0-5 theo ADR 0003 và review #3: DACL lấy SID từ token front + nhãn NWNR; kiểm front (tạo trước agent, SID user, thư mục exe); một client, từ chối client lạ và pipe giả, `FIRST_PIPE_INSTANCE`; `launch_agent` qua UAC hoặc RunAsInvoker, `WinError::UacCancelled`; I/O overlapped đọc/ghi song song; khung theo dòng có giới hạn (không đổi `tos-ipc`); `harden_dll_search`. R-P1-14 `nofollow.rs`: `open_beneath`/`open_child` mở từng cấp bằng `NtCreateFile` tương đối handle cha với `FILE_OPEN_REPARSE_POINT`, từ chối reparse point. R-P2-5 `wlan.rs` nạp động `wlanapi.dll`; `settings/wifi.rs` chỉ đổi dòng `use`.
- Kiểm tra: theo CI: chưa có kết quả. Tự khai: fmt --check, clippy -D warnings, test, build xanh ở gốc (tos-win 69 qua, 9 ignored có lý do); test wlan đã thử đỏ khi liên kết thẳng.
- Còn lại / chặn: CI #34; UAC over-the-shoulder và bấm "Không" ở UAC chưa thử tay (cần testlab); phần dùng trong `applier.rs` và `tos-agent` (làn C, C-2). Không bị chặn.
- Cần lead: gộp #34; phối hợp dòng `use` trong `settings/wifi.rs` với W1; làn Q thêm `launches_agent_through_uac` vào job "tos-win admin tests". Ghi chú: phiên lỡ đổi nhánh checkout chính vài giây rồi trả về `main`; kiểm lại thấy đúng `main`, `TIEN-DO.md` còn nguyên.

### 2026-12-09 10:25 · Q-1 (musing-benz-77cd02) · làn Q · R-P1-3, R-P1-4, R-P1-5
- Nhánh/PR: `lane/q-ci-testlab` (502c46b) · #32 (mở). CI lúc 10:21: `testlab` xanh, `spikes (p0-4-vss)` xanh, `spikes (p0-5-agent-pipe)` ĐỎ (`pipe_acl_allows_only_user_and_system`, lỗi môi trường CI: SID RID 500 viết tắt "LA"), sau đó sửa ở 769c5e6 và job này xanh ở lần chạy mới; `rust`, `gui`, `spikes (p0-6-transport)` đang chạy.
- Đã làm (tự khai): R-P1-3 thêm 3 job CI (spikes ma trận 3 spike với `XFER_TEST_MB=512`; gui Node 24 npm ci/build/test + fmt/clippy `src-tauri`; testlab chạy `Test-Scripts.ps1`). R-P1-4: `verify-target` kiểm thời gian tạo/sửa, ACL/SID, lỗi IO một file không dừng lượt; `seed-source` schema 2; `Test-Scripts` đòi FAIL đúng 6 mục; `New-Lab` tìm Guest Service Interface theo GUID. R-P1-5: `testlab/Run-E2E.ps1` chạy T1-1..T1-5 từ host qua PowerShell Direct, in bảng, thoát mã 1 khi hỏng.
- Kiểm tra: theo CI: xem trên. Tự khai: ParseFile 6 script PS 5.1 và 7 0 lỗi; verify thử trên thư mục tạm bắt đúng ca hỏng; npm build/test 12/12; src-tauri fmt/clippy; spike p0-4/5/6 xanh (768 MB).
- Còn lại / chặn: chờ CI xanh hết sau 769c5e6. Chưa chạy trên VM: `Run-E2E.ps1` (T1-1..T1-5) và `Test-Scripts` (T0-8), không tính là đạt. Không bị chặn.
- Cần lead: 3 điểm ở "Cần lead chú ý"; thêm dòng T1-7, T1-8, T2-x, T3-x vào `TON-DONG.md`.

### 2026-12-09 10:21 · P1-11 / C-1 vòng 1 (local_ làn C) · làn C · R-P1-6..13
- Nhánh/PR: `lane/c-p1-con-sot` · #33 (mở, CI `rust` đang chạy lúc ghi)
- Đã làm (tự khai): R-P1-6 máy cũ không ghi log lên ổ (scan/send ra màn hình, export ghi `tos-export.log` trong gói; thêm `tos_core::init_screen_log`); R-P1-7 export chặn ổ hệ thống và ổ nguồn; R-P1-8 Ctrl+C gỡ luật tường lửa, thoát 130; R-P1-9 receive xóa `incoming\<id>` sau khi áp không lỗi; R-P1-10 lỗi đọc file không bị coi là mất kết nối (thoát mã 6); R-P1-11 `report --package` kiểm `check_package_id`; R-P1-12 `--to` nhận IPv6 trần; R-P1-13 thêm test áp dở chạy lại, khác SID, từ chối mã ghép.
- Kiểm tra: theo CI: chưa có kết quả (tự khai: fmt/clippy/test/build xanh ở máy dev không admin; tos-cli 5 đơn vị + 12 tích hợp; 2 test admin ignored đã nằm trong bước `--ignored` của CI, filter `vss_ firewall_`)
- Còn lại / chặn: R-P1-9 kiểm chỗ trống trước khi nhận (chờ hợp đồng transport); R-P2-8 chờ #33 gộp; `testlab/README.md` (làn Q).
- Cần lead: 4 điểm ở mục "C-1 chờ lead quyết". Không có lệch lời tự khai vì CI chưa xong.

### 2026-12-09 10:05 · lane-m-adr8-che-debug · làn M · M-1 (R-P3-6, R-P1-16, R-P1-15 phần ADR)
- Nhánh/PR: `lane/m-adr-0009` (có trên origin, 47bc130) · #31 (mở; CI chưa kiểm được lúc ghi, `gh` quá thời gian chờ, phiên tự khai vừa bắt đầu chạy)
- Đã làm: `docs/adr/0009-kiem-tra-truoc-huy-ghep-doi-cho-trong-ho-so.md` (đề xuất, chỉ tài liệu): (a) `Call::Preflight` → `Reply::Preflight(Preflight{checks,total_bytes,estimate_secs})`, `Check{code,severity,title,detail}`, 14 `CheckCode`, `start` chặn khi còn error và trả lời khi đã nhận việc; (b) `Call::CancelPair` + `Event::Unpaired{peer_cancelled|connection_lost}`, thế hệ ghép đôi; (c) `Call::TargetInfo` → `Reply::TargetInfo` (chỗ trống từng ổ, ổ từng gốc); (d) `JournalAction::ProfileCreated{sid,path,dir_id}`, tạo trước ghi sau, `DeleteProfileW` chỉ khi mọi bước khác hoàn tác xong, hậu kiểm; quy tắc đọc journal mới. Có bảng tương thích ngược; chỉ `ipc-frame.schema.json` đổi. Codex read-only phản biện 13 điểm, đã đưa cả 13 vào ADR. ADR 0002 thêm một dòng R-P1-16 (snapshot COM còn ~361 giây sau khi tiến trình bị giết).
- Kiểm tra: theo CI: chưa có; tự khai: fmt/clippy/test/build xanh (không đổi mã).
- Còn lại / chặn: chờ CI và lead duyệt; vòng 2 cài mã theo mục "Việc cài đặt" (M-2, C-2, W2-2, T, U-2). Không bị chặn.
- Cần lead: duyệt ADR 0009 (Preflight là struct thay vì `Vec<Check>`; thêm `dir_id` vào `ProfileCreated`; thêm mã ngoài danh sách #19; `start` trả lời khi đã nhận việc); gộp #31.

### 2026-12-09 10:00 · Agent PM · làn lead · R-P2-11
- Người dùng quyết R-P2-11 chọn (a): `tos-cli` áp mục `RunContext::Admin`; mục `RunContext::User` thành việc làm tay (`ItemStatus::Manual` + `ManualTask` tiếng Việt, không chứa bí mật). Ngoại lệ chỉ cho applier chứng minh làm đúng cho user đích khi chạy admin, theo danh sách cho phép tường minh (ứng viên devconfig). Biến môi trường user làm tay tới khi R-P2-2 gộp. GUI (P3-6) áp mục User sau. Không đổi `tos-model`.
- Giao: gộp vào PR 2 của C-1 (`local_f8c3b63d-84ea-41ab-b096-7240f246cc24`, nhánh `lane/c-p2-noi-cli`); tin nhắn xếp hàng chờ phiên xong lượt hiện tại (tự khai, chưa kiểm).
- Vòng 1 đang chạy: C-1, W2-1, M-1, U-1 (phiên cũ), W1 (`local_76239370-6c4e-4c39-8255-f7081a6d542e`), Q-1 (`local_07707403-f512-4a96-b68e-c4a6ccb56d83`).

### 2026-12-09 09:38 · lead · review và gộp ADR 0008
- #26 (cảnh báo CLI) gộp `c7302fd`; #25 (cảnh báo GUI, lead chạy npm test 12/12 và build trên máy vì CI chưa build GUI) gộp `b23c507`; #27 (làn M) gộp `a23cb46`.
- #29 (DACL journal): review tìm lỗ hổng mục cài sẵn (user thường tạo trước `journal.jsonl` có DACL được bảo vệ trong `%ProgramData%`). Phiên sửa: từ chối mở journal khi thư mục journal/`backup/` có liên kết, DACL được bảo vệ riêng hoặc chủ sở hữu lạ, kèm test. Gộp `bdb2b91`.
- ADR 0008 cài xong; quyết định của lead ghi ở "Cần lead chú ý".

### 2026-12-09 09:45 · PM · ra-soat-ton-dong · P1, P2, P3
- Thêm mục "Tồn đọng P1, P2, P3": 41 mục (P1 19, P2 13, P3 9); 32 việc agent (gồm R-P1-15, R-P3-6 cần lead duyệt ADR 0009 trước), 4 máy thật, 5 quyết định. Kế hoạch giao 6 khối vòng 1. Không đổi trạng thái task.

### 2026-12-09 09:11 · lane-w-adr8-dacl-journal · làn W + C · ADR 0008 mục 6 + mục 2 (journal)
- Nhánh/PR: `lane/w-adr8-dacl-journal` (95e1bc2) · #29 (mở, mergeable, CI `rust` IN_PROGRESS)
- Đã làm (tự khai): `tos-win` `backup::protect_dir` + `ADMIN_ONLY_DIR_SDDL` (O:BA, PROTECTED_DACL, BA+SY toàn quyền OICI, lan kế thừa, từ chối junction). `tos-core`: `FsOps::protect_dir`; `FileJournal::start/resume` khóa thư mục journal rồi `backup/` trước khi tạo/đọc, lỗi thì không mở; thêm `start_with/resume_with`. Dòng journal hỏng chỉ ghi dòng, cột, classify.
- Kiểm tra: theo CI: chưa xong (tự khai: fmt/clippy/test workspace xanh trên máy không admin; test admin #[ignore] chưa chạy)
- Còn lại / chặn: chờ CI xanh; ACE SID task + niêm phong file giữ chỗ (tos-agent); xóa journal hết hạn (P6). Không chặn.
- Cần lead: chấp nhận hành vi không-admin (DACL BA+SY+user, log warn) hay đòi lỗi (xem mục "Cần lead chú ý").

### 2026-12-09 09:15 · PM · tong-hop
- Rà lại PR/phiên: #23 đã gộp; #25, #26, #27, #28 mở, CI đang chạy; thêm phiên W+C DACL journal (chưa PR). Không đổi trạng thái task Pn-m.

### 2026-12-09 09:10 · lane-m-adr8-che-debug · làn M · ADR 0008 mục 1, 2, 3, 7
- Nhánh/PR: `lane/m-adr8-che-debug` · #27 (mở, CI `rust` đang chạy, mergeable)
- Đã làm: `Debug` viết tay cho `SettingItem` (payload ẩn), `JournalAction::Setting` (undo ẩn), `RegData` (chuỗi/byte chỉ in độ dài); serde/schema/IPC không đổi. `tos-package/read.rs` lỗi chỉ ghi classify/dòng/cột. `tos-ipc` decode trả `DecodeError`. `AGENTS.md`: thêm điều cấm (mục 3). Test bằng bí mật giả ở tos-model, tos-package, tos-ipc.
- Kiểm tra: theo CI: chưa xong (IN_PROGRESS) (tự khai: fmt/clippy/test/build xanh trên máy)
- Còn lại / chặn: chờ CI xanh; `tos-core/src/journal.rs` (làn C) còn nối lỗi serde. Không bị chặn.
- Cần lead: gộp #27 (sửa AGENTS.md ngoài làn); quyết có thêm hàm mô tả lỗi serde công khai ở tos-model không.

### 2026-12-09 09:03 · adr8 cảnh báo gói (GUI) · làn U · ADR 0008 mục 5
- Nhánh/PR: `lane/u-adr8-canh-bao-goi` (4731aa6) · #25 (mở, CI `rust` đang chạy)
- Đã làm: màn Kiểm tra hiện cảnh báo cố định (role="note", nút bắt đầu aria-describedby) khi máy cũ xuất ra ổ rời và máy mới nhận qua mạng; không hiện khi máy cũ gửi qua mạng hoặc máy mới nhập từ ổ rời. Chuỗi trong `vi.json` (`preflight.packageWarning.*`). Chào mừng lưu `tos.link`; hàm `writesPackage(role, link)` ở `screens/chao-mung/role.ts`.
- Kiểm tra: theo CI: chưa xong. Tự khai: npm test 12/12 (thêm `tests/package-warning.test.ts`), npm run build xanh, cargo fmt/clippy/test xanh, thử tay vite dev 4 tổ hợp sáng/tối.
- Còn lại / chặn: chờ CI xanh, review. Phần CLI ở #26 (làn C). Chưa có test component (P3-7), chưa chụp High Contrast. Không bị chặn.
- Cần lead: có hiện cảnh báo khi máy mới nhập gói từ ổ rời không.

### 2026-12-09 09:03 · lane-c-adr8-canh-bao-goi · làn C · ADR 0008 mục 5 (CLI)
- Nhánh/PR: `lane/c-adr8-canh-bao-goi` · #26 (mở, mergeable, CI `rust` đang chạy)
- Đã làm (tự khai): hằng `PACKAGE_UNENCRYPTED_WARNING` trong `tos-cli/src/lib.rs`; trường `Env.warn`; `export` in sau `check_export_target`, `receive` in sau `open_pending`. Luôn hiện, không chặn, không cờ tắt. Test mới trong `flow.rs` + unit test chuỗi.
- Kiểm tra: theo CI: chưa có kết quả (đang chạy) (tự khai: fmt/clippy/test/build xanh trên máy)
- Còn lại / chặn: chờ CI xanh; phần GUI (làn U) chưa làm. Không chặn.
- Cần lead: duyệt và gộp #26; lưu ý `Env.warn` công khai.

### 2026-12-09 07:19 · lead P0–P1 · review và gộp #24, #21, #18
- #24 (TON-DONG Phase 1): gộp `61fb05f`.
- #21 (ADR 0008 che bí mật): đối chiếu với mã trên main, đúng; gộp `cdac017`. Sinh việc mới cho làn M, C, U, W (xem "Cần lead chú ý").
- #18 (P2 vòng 1): fmt/clippy/test xanh trên bản ghép với main. Lead sửa `env.rs` theo ADR 0008 (che giá trị biến trong `Debug`, lỗi serde không trích giá trị) kèm test; gộp `f7d3c6b`.
- P2-1, P2-4, P2-12, P2-14 → Xong (chưa nối vào `tos-cli`, chưa thử máy thật).

### 2026-12-09 02:40 · lead P0–P1 · review và gộp P1-11
- #15 (nối API Windows thật): review không có lỗi chặn, gộp `b6a7809`.
- #16 (tos-cli): review tìm 4 lỗi chặn (mã gói trong manifest không kiểm → ghi báo cáo ra ngoài; hai user cũ cùng tên ngắn dồn vào một hồ sơ; `export` tạo thư mục trên ổ máy cũ trước khi kiểm; journal mở sau khi đã tạo hồ sơ/nhận gói). Lead sửa kèm 2 test, CI xanh, gộp `27a2c15`.
- #19 (P3-5) đã gộp 02:05 (không qua phiên này).
- P1-12, P3-6, P3-7 hết bị chặn.

### 2026-12-09 02:03 · PM · tong-hop · khởi tạo bảng tiến độ
- Điền đầy đủ Tổng quan, Theo phase, Bảng task (69 task P0..P6), Phiên đang chạy, Cần lead chú ý.
- Căn cứ: `gh pr list` (22 PR), `gh pr view` CI các PR mở (#15, #16, #18, #21 xanh; #19 chưa kết luận), `git worktree list`, `git log main`, ADR và file trong repo.
- P0-1, P0-2, P0-9 xác nhận Xong theo commit/file thẳng trên main (không có PR mang ID).
- Lệch: #20 và #22 đã gộp nhưng phiên báo còn mở.

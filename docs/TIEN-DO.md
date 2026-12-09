# Tiến độ dự án Transfer OS

File này do agent **PM** (`.claude/agents/pm.md`) cập nhật. Người và agent khác không sửa tay;
muốn ghi tiến độ thì gọi PM (xem `AGENTS.md`, mục "Báo cáo tiến độ"). Trạng thái task lấy từ PR/CI,
không lấy từ lời tự khai.

Cập nhật lần cuối: 2026-12-09 09:38 (lead, sau khi gộp #26, #25, #27, #29; mục Tồn đọng do PM rà soát 09:45)

## Tổng quan

- **30/69 task Xong (43,5%)**; 0 Review; 0 Chặn; 39 Chờ.
- Phase hiện tại: **Phase 1 xong phần mã, còn P1-12 (E2E trên testlab, người dùng chạy trên VM)**; song song Phase 2 (vòng 1 đã gộp: P2-1, P2-4, P2-12, P2-14) và Phase 3 (P3-1..P3-5 đã gộp).
- PR mở: #28 (PM thêm chế độ rà soát tồn đọng, chỉ sửa `.claude/agents/pm.md`). ADR 0008 đã cài xong: #27, #29, #26, #25 đã gộp.

## Theo phase

| Phase | Tổng task | Xong | Review | Đang làm | Chờ/Chặn | % xong |
|---|---|---|---|---|---|---|
| P0 | 10 | 10 | 0 | 0 | 0 | 100% |
| P1 | 12 | 11 | 0 | 0 | 1 | 92% |
| P2 | 14 | 4 | 0 | 0 | 10 | 29% |
| P3 | 7 | 5 | 0 | 0 | 2 | 71% |
| P4 | 11 | 0 | 0 | 0 | 11 | 0% |
| P5 | 7 | 0 | 0 | 0 | 7 | 0% |
| P6 | 8 | 0 | 0 | 0 | 8 | 0% |
| **Tổng** | **69** | **30** | **0** | **0** | **39** | **43,5%** |

## Bảng task

| ID | Task (ngắn) | Làn | Trạng thái | PR / nhánh | Ghi chú |
|---|---|---|---|---|---|
| P0-1 | git init, workspace, luật agent, CI khung | Q | Xong | commit 5f931aa (thẳng main) | Căn cứ: git log có "P0-1: khung workspace Rust, luật agent, CI, kế hoạch"; không có PR mang ID |
| P0-2 | CI GitHub Actions | Q | Xong | `.github/workflows/ci.yml` (thẳng main, cùng 5f931aa) | Căn cứ: file ci.yml tồn tại, PR #1..#22 đều có check `rust`. Chưa chạy `spikes/` và `apps/gui` trong CI (TON-DONG) |
| P0-3 | Hợp đồng giữa các crate | M | Xong | #1 `lane/m-contracts` | `docs/adr/0001-hop-dong.md`, `docs/schema/` có mặt |
| P0-4 | Spike VSS | W | Xong | #4 `lane/w-vss` | ADR 0002. T0-2 (Win10) hoãn tới P6-8 |
| P0-5 | Spike agent admin + GUI qua named pipe | W | Xong | #3 `lane/w-agent-pipe-spike` | ADR 0003. Chờ thử máy thật T0-3, T0-4 |
| P0-6 | Spike truyền mạng | T | Xong | #6 `lane/t-transport-spike` | ADR 0004. Chờ thử máy thật T0-1 (≥ 90 MB/s trên 1 GbE) |
| P0-7 | Spike Tauri 2 + Mica | U | Xong | #5 `lane/u-gui-shell` | ADR 0005. Ảnh Win10 hoãn (T0-5) |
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
| P1-12 | E2E testlab Win11→Win11 | Q | Chờ | — | Hết phụ thuộc mã; cần testlab (T0-7) trên máy thật, hướng dẫn ở `testlab/README.md` |
| P2-1 | Wi-Fi | W | Xong | #18 | Mẫu cho các loại sau. Chưa nối vào `tos-cli`; chưa thử máy thật |
| P2-2 | Máy in mạng | W | Chờ | — | Nên giao Codex theo mẫu sau khi P2-1 gộp |
| P2-3 | Ổ mạng map | W | Chờ | — | Như P2-2 |
| P2-4 | Biến môi trường | W | Xong | #18 | Lead sửa che giá trị theo ADR 0008. Chưa nối vào `tos-cli` |
| P2-5 | Hình nền, theme | W | Chờ | — | Như P2-2 |
| P2-6 | Vùng, ngôn ngữ, bộ gõ | W | Chờ | — | Như P2-2 |
| P2-7 | Gói điện năng | W | Chờ | — | Như P2-2 |
| P2-8 | Font | W | Chờ | — | Như P2-2 |
| P2-9 | hosts, proxy | W | Chờ | — | Như P2-2 |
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
| P3-7 | Test Playwright chế độ mock | U | Chờ | — | P3-3..P3-5 đã gộp: làm được |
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
| P6-8 | Hỗ trợ Windows 10 22H2 | W | Chờ | — | Gồm T0-2, T0-5 |

(Làn ở Phase 2 và các task P4-10, P5, P6 là suy ra từ nội dung vì KE-HOACH.md không ghi làn cho các bảng này; chỉnh nếu lead phân khác.)

## Phiên đang chạy

| Phiên | Làn | Task | Nhánh / worktree | PR | Trạng thái |
|---|---|---|---|---|---|
| Plan Phase 3 và Phase 2 (lead P2–P3) | lead | điều phối P2, P3 | checkout chính | — | Đang chạy |
| Ứng dụng sao chép dữ liệu giữa hai máy (lead P0–P1) | lead | điều phối P0, P1 | checkout chính | — | Idle |
| Thứ tự ưu tiên Phase 2 | M | ADR 0008 | `lane/m-adr-0008-bi-mat` / `m-adr-0008` | #21 (đã gộp) | Idle, có thể đóng |
| lane-m-adr8-che-debug | M | ADR 0008 mục 1, 2, 3, 7 (không thuộc task Pn-m) | `lane/m-adr8-che-debug` / `lane-m-adr8-che-debug-51ef6e` | #27 (đã gộp) | Idle, có thể đóng |
| adr8 cảnh báo gói (GUI) | U | ADR 0008 mục 5 | `lane/u-adr8-canh-bao-goi` / `lane-u-adr8-canh-bao-goi-7f795d` | #25 (đã gộp) | Idle, có thể đóng |
| adr8 DACL journal (W+C) | W+C | ADR 0008/0007 mục 5 (không thuộc task Pn-m) | `lane/w-adr8-dacl-journal` / `lane-w-adr8-dacl-journal-9355ad` | #29 (đã gộp) | Idle, có thể đóng |
| Thư mục share trên 10.10.10.41 | — | chưa rõ (không thuộc task nào) | checkout chính | — | Chờ người dùng trả lời |
| P3-5: Kiểm tra trước, Đang chuyển, Hoàn tất, Hoàn tác | U | P3-5 | `lane/u-p3-5-chuyen-hoan-tac` / `sad-cartwright-ba20e2` | #19 (đã gộp) | Idle, có thể đóng |
| P3-4: màn Quét + Chọn | U | P3-4 | `lane/u-p3-4-quet-chon` / `magical-saha-b06cc6` | #22 (đã gộp) | Idle, có thể đóng |
| P3-3: màn Chào mừng + Kết nối | U | P3-3 | `lane/u-p3-3-chao-mung-ket-noi` / `trusting-lumiere-4882f4` | #20 (đã gộp) | Idle, có thể đóng |
| P1-11: tos-cli + nối API Windows thật | C | P1-11 | `lane/c-p1-cli` / `modest-proskuriakova-71cf82` | #16, #15 (đã gộp) | Idle, có thể đóng |
| ADR 0008 mục 5: cảnh báo gói chưa mã hóa (CLI) | C | ADR 0008 mục 5 (không thuộc task Pn-m) | `lane/c-adr8-canh-bao-goi` / `lane-c-adr8-canh-bao-goi-8678b3` | #26 (đã gộp) | Idle, có thể đóng |
| (không có phiên riêng) | W | P2-1, P2-4, P2-12, P2-14 | `lane/w-p2-round1` / `w-p2-round1` | #18 (đã gộp) | — |
| Các phiên đã gộp xong (P1-5/6, P1-7..10, P1-1..3, P1-4, P0-6, P0-9, P0-7/8, P0-5) | — | — | — | #13, #10, #11, #12, #9, #6, #7, #5, #3 | Idle |

## Cần lead chú ý

**PR chờ gộp:** chỉ còn #28 (agent PM, chế độ `ra-soat-ton-dong`). #15, #16, #18, #19, #21, #23, #24, #25, #26, #27, #29 đã gộp 2026-12-09.

**ADR 0008 đã cài xong** (`docs/adr/0008-che-bi-mat.md`): #27 làn M (`Debug` che bí mật, lỗi serde của gói/IPC, điều cấm trong `AGENTS.md`), #29 làn W+C (DACL chỉ BA+SY cho thư mục journal và `backup/`, từ chối mở khi có mục cài sẵn, lỗi serde của journal), #26 làn C và #25 làn U (cảnh báo gói chưa mã hóa). P1-12 có Wi-Fi và việc gộp P2-11, P2-13 hết bị chặn. Còn lại: ACE cho SID task và niêm phong file giữ chỗ (ADR 0007 mục 5–6, việc của `tos-agent` khi có `ReserveBackup`); xóa journal hết hạn (P6).

**Lead đã quyết (review ADR 0008):**
- #29: chạy không admin thì DACL gồm BA + SY + chính user và log warn — chấp nhận (`tos-cli` thật đòi admin, agent chạy SYSTEM).
- #27: không thêm hàm mô tả lỗi serde công khai trong `tos-model`; `journal.rs` đã tự che trong #29.
- #26: trường `Env.warn` công khai trong `tos-cli` — chấp nhận (không phải hợp đồng `tos-model`).
- Còn chờ người dùng: có hiện cảnh báo gói khi máy mới nhập gói từ ổ rời không (R-P3-8).

**Lệch lời tự khai / thông tin:**
- Danh sách phiên báo PR #20 (P3-3) và #22 (P3-4) "mở", nhưng GitHub ghi cả hai **đã gộp** 2026-12-08 19:02. Đã ghi task Xong theo GitHub.

**Worktree có thể dọn (nhánh đã gộp):** `trusting-lumiere-4882f4` (#20), `magical-saha-b06cc6` (#22), `sad-cartwright-ba20e2` (#19), `modest-proskuriakova-71cf82` (#16), `m-adr-0008` (#21), `w-p2-round1` (#18), `lane-m-adr8-che-debug-51ef6e` (#27), `lane-w-adr8-dacl-journal-9355ad` (#29), `lane-c-adr8-canh-bao-goi-8678b3` (#26), `lane-u-adr8-canh-bao-goi-7f795d` (#25). Nhánh `lane/c-p1-core`, `lane/m-p1-package`, `lane/t-p1-transport`, `lane/w-p1-profile-walk-backup`, `claude/lane-*` là nhánh cũ đã gộp, có thể xóa.

**Tồn đọng máy thật** (`docs/TON-DONG.md`): T0-1, T0-3, T0-4, T0-6, T0-7, T0-8 đều **chưa có kết quả**; T0-2, T0-5 hoãn tới P6-8.

**Việc kỹ thuật còn mở:** CI chưa chạy `spikes/` và `apps/gui` (làn Q), chưa xếp lịch. Việc để sau của P1-11 (log trên máy cũ, Ctrl+C khi `receive`, dọn `incoming`, test SID khác, ...) ghi ở `docs/TON-DONG.md` (#24). Từ review #18: hoàn tác biến môi trường của user ghi vào HKCU của tiến trình đang chạy, không theo `JournalEntry::user`, cần xử lý khi nối rollback cài đặt; `exclusion_patterns` của P2-14 trộn đường dẫn gốc hồ sơ và gốc ổ, cần tách khi nối vào `tos-cli`; `wlanapi.dll` liên kết trực tiếp (exe không chạy trên Windows Server không có WLAN).

## Tồn đọng P1, P2, P3

Rà soát `ra-soat-ton-dong` 2026-12-09 09:40, trên `origin/main` `bdb2b91` (PR #1..#29 đã gộp, trừ #28 của PM). Mục tiêu: P1, P2, P3 trọn vẹn.
Làn W chia hai khối cùng lúc: **W1** chỉ sửa `crates/tos-win/src/settings/`, **W2** chỉ sửa file ngoài `settings/` của `tos-win` (chung `Cargo.toml`/`lib.rs`, xung đột nhỏ, rebase khi gộp).
Khối = một phiên. Vòng 1 giao ngay; vòng sau giao khi vòng trước đã gộp.

| ID | Phase | Làn | Việc | Nguồn | Loại | Giao cho | Trạng thái |
|---|---|---|---|---|---|---|---|
| R-P1-1 | P1 | Q | P1-12 E2E testlab: T1-1..T1-6 (ổ rời, LAN ngắt/nối lại, tài khoản chưa đăng nhập, khác SID, luật tường lửa, cáp USB/Thunderbolt) kèm Wi-Fi (đã đủ điều kiện ADR 0008 mục 6 sau #29) | KE-HOACH P1-12; TON-DONG T1-1..T1-6 | máy thật | Người dùng | Chờ người dùng |
| R-P1-2 | P1 | Q | Dựng và thử testlab: T0-1 (≥ 90 MB/s 1 GbE), T0-3, T0-4 (UAC), T0-7, T0-8; T0-6 duyệt mockup (mắt người) | TON-DONG Phase 0 | máy thật | Người dùng | Chờ người dùng |
| R-P1-3 | P1 | Q | CI chạy `spikes/*` (`cargo test --manifest-path`) và `apps/gui` (`npm ci && npm run build && npm test`, `cargo clippy` trong `src-tauri`) | TON-DONG (review P0); ADR 0004, 0005; #17 | agent | Q-1 | Chưa giao |
| R-P1-4 | P1 | Q | Testlab: Test-Scripts kiểm đúng mục FAIL; kiểm thời gian/ACL file; verify không dừng cả lượt khi một file lỗi IO; băm ADS đọc lại từ đĩa; New-Lab tìm integration service theo GUID | TON-DONG (review P0) | agent | Q-1 | Chưa giao |
| R-P1-5 | P1 | Q | `testlab/Run-E2E.ps1` chạy tự động kịch bản T1-1..T1-5 trong VM (người dùng chỉ chạy một lệnh), tự gọi `verify-target.ps1`; thêm kiểm ACL/SID vào verify (T1-4) | `testlab/README.md` mục E2E; TON-DONG T1-4 | agent (không tuyên bố đạt khi chưa chạy trên VM) | Q-1 | Chưa giao |
| R-P1-6 | P1 | C | `scan`/`export`/`send` ghi log `C:\ProgramData\TransferOS\logs\tos.log` lên máy cũ (trái luật "máy nguồn chỉ đọc"): ghi log vào gói trên ổ rời hoặc chỉ ra màn hình | TON-DONG (review P1-11) | agent | C-1 | Chưa giao |
| R-P1-7 | P1 | C | `export` chỉ chặn ổ hệ thống; chặn cả ổ đang chụp VSS (Documents chuyển sang D:) | TON-DONG (review P1-11) | agent | C-1 | Chưa giao |
| R-P1-8 | P1 | C | Ctrl+C khi `receive` bỏ qua Drop luật tường lửa: bắt Ctrl+C (crate `ctrlc`, không `unsafe`), dọn luật | TON-DONG (review P1-11) | agent | C-1 | Chưa giao |
| R-P1-9 | P1 | C | `receive`: kiểm chỗ trống trước khi nhận (cần gấp đôi vì gói cùng ổ), dọn `incoming\<id>` sau khi xong | TON-DONG (review P1-11) | agent | C-1 | Chưa giao |
| R-P1-10 | P1 | C | Lỗi đọc file trên máy cũ sau ghép đôi bị coi là mất kết nối (thử lại 10 phút): phân biệt lỗi đọc cục bộ với lỗi mạng | TON-DONG (review P1-11) | agent | C-1 | Chưa giao |
| R-P1-11 | P1 | C | `report --package` kiểm mã gói (`check_package_id`) | TON-DONG (review P1-11) | agent | C-1 | Chưa giao |
| R-P1-12 | P1 | C | `--to` nhận IPv6 trần (`fe80::1`, `[fe80::1]:47820`) | TON-DONG (review P1-11) | agent | C-1 | Chưa giao |
| R-P1-13 | P1 | C | Test thiếu: ngắt giữa lúc áp rồi chạy lại; nguồn/đích khác SID (đổi SID trong ACL); từ chối mã ghép | TON-DONG (review P1-11) | agent | C-1 | Chưa giao |
| R-P1-14 | P1 | W2 rồi C | Applier mở từng cấp theo handle (hết TOCTOU, bỏ `shortcut:` ở `applier.rs`): W2 thêm hàm mở từng cấp với `FILE_FLAG_OPEN_REPARSE_POINT` trả handle; C dùng ở vòng 2 | TON-DONG; `applier.rs:8` | agent | W2-1, C-2 | Chưa giao |
| R-P1-15 | P1 | M, W2, C | Hồ sơ do `CreateProfile` tạo không vào journal nên `rollback` không xóa: cần `JournalAction::ProfileCreated` + `DeleteProfileW` | TON-DONG (review P1-11); #15 | quyết định (ADR 0009) rồi agent | M-1 (ADR), M-2, W2-2, C-2 | Chưa giao |
| R-P1-16 | P1 | M | ADR 0002 ghi thêm: tiến trình bị giết thì snapshot VSS (COM) còn khoảng 361 giây rồi tự mất (ngoài làn, ghi rõ trong PR) | TON-DONG | agent | M-1 | Chưa giao |
| R-P1-17 | P1 | T | `net/mod.rs:324` lỗi phiên bị bỏ qua im lặng: báo qua callback/kênh sự kiện để C chuyển lên GUI | `shortcut:` ở `net/mod.rs`; ADR 0004 | agent | T-2 | Chưa giao |
| R-P1-18 | P1 | W | ADR 0002 "Việc sau": đường dự phòng WMI, chép `NTUSER.DAT` user khác từ snapshot, cảnh báo file OneDrive chờ tải, tiến độ VSS lên GUI. Không tiêu chí P1 nào cần | ADR 0002 | quyết định (làm trong P1 hay hoãn) | Lead | Chờ người dùng |
| R-P1-19 | P1 | — | Xác nhận T0-2, T0-5 hoãn tới P6-8 (Win10) không tính vào P1 | TON-DONG | quyết định | Lead | Chờ người dùng |
| R-P2-1 | P2 | W1 | P2-5 hình nền/theme, P2-6 vùng/ngôn ngữ/bộ gõ, P2-7 gói điện năng, P2-8 font, P2-9 hosts/proxy (mỗi loại một file, theo mẫu `env.rs`/`wifi.rs`, quy ước `settings/mod.rs`) | KE-HOACH P2 | agent (Codex hợp, Claude duyệt) | W1-1 | Chưa giao |
| R-P2-2 | P2 | W1 | Hoàn tác biến môi trường của user hiện ghi vào HKCU của tiến trình đang chạy: phải theo `JournalEntry::user` (hive của SID đích) | #18 review; TIEN-DO | agent | W1-1 | Chưa giao |
| R-P2-3 | P2 | W1 | `exclusion_patterns` của P2-14 trộn đường dẫn gốc hồ sơ với gốc ổ: tách hai loại | #18 review | agent | W1-1 | Chưa giao |
| R-P2-4 | P2 | W1 | `wifi.rs:163` thay bộ đọc XML tự viết (`shortcut:`) bằng parser XML thật | `wifi.rs` | agent | W1-1 | Chưa giao |
| R-P2-5 | P2 | W2 | `wlanapi.dll` liên kết trực tiếp: dùng delay-load để exe vẫn chạy trên Windows Server không có WLAN | #18 | agent | W2-1 | Chưa giao |
| R-P2-6 | P2 | W1 | P2-2 máy in mạng, P2-3 ổ mạng map, P2-10 VPN (rasphone.pbk): chạy phiên user | KE-HOACH P2 | agent (Codex hợp) | W1-2 | Chưa giao |
| R-P2-7 | P2 | W1 | P2-11 chứng chỉ PFX và P2-13 Credential Manager (DPAPI, khóa riêng): Claude tự viết; hết chặn vì DACL journal đã gộp (#29) | KE-HOACH P2; ADR 0008 mục 6 | agent (Claude, không giao Codex) | W1-3 | Chưa giao |
| R-P2-8 | P2 | C | Nối P2-1 (Wi-Fi), P2-4 (env hệ thống), P2-12 (devconfig) vào `tos-cli`: collector trong `source::prepare`, bảng applier cho import và `rollback` (hiện chỉ `FileApplier`), báo cáo | TIEN-DO "chưa nối vào tos-cli"; `target.rs:317,442` | agent | C-1 (PR thứ hai) | Chưa giao |
| R-P2-9 | P2 | C | Nối P2-14 (cloud) vào `source::prepare`, env của user (sau R-P2-2), P2-5..P2-9 (sau R-P2-1) | #18; TIEN-DO | agent | C-2 | Chưa giao |
| R-P2-10 | P2 | C | Nối P2-2, P2-3, P2-10, P2-11, P2-13 (mục phiên user) | KE-HOACH P2 | agent, sau quyết định R-P2-11 | C-3 | Chưa giao |
| R-P2-11 | P2 | — | Quyết định: `tos-cli` chạy admin thì áp mục `RunContext::User` thế nào (ADR 0007 giao `UserTask` cho GUI/phiên user; CLI không có phiên user). Chọn: (a) CLI chỉ áp mục máy, mục user thành việc làm tay; (b) lệnh con chạy lại bằng chính user; (c) chờ GUI | ADR 0007; `tos-ipc` `UserOp` | quyết định | Lead | Chờ người dùng |
| R-P2-12 | P2 | — | Thử máy thật các loại P2: ghi HKLM env, ghi/hoàn tác hồ sơ Wi-Fi, hive user chưa đăng nhập, ACL `.ssh` sau đổi SID, dò OneDrive/DriveFS/Dropbox, rồi từng loại mới. TON-DONG chưa có dòng `T2-x` | #18 "Chưa thử trên máy thật" | máy thật | Người dùng (lead thêm `T2-x`) | Chờ người dùng |
| R-P2-13 | P2 | — | ADR 0008 còn ghi "đề xuất": đổi thành "đã duyệt" (hàm mô tả lỗi serde dùng chung: lead đã quyết không thêm) | ADR 0008; TIEN-DO "Cần lead quyết" | quyết định | Lead | Chờ người dùng |
| R-P3-1 | P3 | U | P3-7: Playwright trên chế độ mock; kiểm bàn phím, ARIA/axe, High Contrast (`forcedColors: active`), chụp ảnh High Contrast (thiếu ở #25) | KE-HOACH P3-7; #25 | agent | U-1 | Chưa giao |
| R-P3-2 | P3 | U | `PROTOCOL = 1` khai trong màn Chào mừng: chuyển vào `src/ipc`; thu hẹp `core:default`; ghi bên thứ ba (lucide ISC) và `tauri build` (`custom-protocol`) vào README | #20; ADR 0005 review | agent | U-1 | Chưa giao |
| R-P3-3 | P3 | W2 | Mô-đun pipe thật trong `tos-win` từ spike P0-5: pipe server với SDDL, kiểm client, khởi động agent bằng UAC (`ShellExecuteEx runas`), `--no-elevate` cho test | ADR 0003 "Hệ quả"; KE-HOACH P3-6 | agent | W2-1 | Chưa giao |
| R-P3-4 | P3 | C | `tos-agent` thật (hiện chỉ `println!`): vòng lặp pipe nhận `Request` của `tos-ipc`, chạy `tos-core`, phát `Event`; `ReserveBackup`/`JournalRecord`/`UserTask` theo ADR 0007 | ADR 0007 "Chưa làm"; `tos-agent/src/main.rs` | agent | C-2 (sau W2-1, M-2) | Chưa giao |
| R-P3-5 | P3 | U | P3-6: nối GUI với agent thật (backend Tauri khởi động agent qua UAC một lần, `src/ipc` chọn backend trong Tauri, hộp chọn thư mục ổ rời, `IpcJournal`) | KE-HOACH P3-6; ADR 0007; #20 | agent | U-2 (sau R-P3-3, R-P3-4) | Chưa giao |
| R-P3-6 | P3 | M | ADR 0009 (chỉ viết ADR, lead duyệt rồi mới đổi mã): `Request::Preflight` + `Check` (đề xuất của #19), lệnh hủy ghép đôi (#20), dung lượng trống máy đích cho màn Chọn (#22), `JournalAction::ProfileCreated` (R-P1-15) | #19, #20, #22 mục "đề xuất"; TON-DONG | quyết định (lead duyệt) | M-1 | Chưa giao |
| R-P3-7 | P3 | M, C, U | Cài ADR 0009 sau khi duyệt: M đổi `tos-model`/`tos-ipc`/schema; C trả `Check` thật từ planner; U bỏ `kiem-tra/mock.json`, thêm nút hủy ghép và dung lượng trống | #19, #20, #22 | agent | M-2, C-2, U-2 | Chưa giao |
| R-P3-8 | P3 | — | Quyết định: có hiện cảnh báo gói chưa mã hóa khi máy mới nhập gói từ ổ rời? Hiện không, đúng chữ ADR 0008 mục 5 | #25; TIEN-DO | quyết định | Lead | Chờ người dùng |
| R-P3-9 | P3 | — | Thử `npm run tauri dev` trên Win11: màu nhấn/trong suốt/High Contrast đổi khi app đang mở (P3-1), UAC một lần (P3-6), 6 màn trong cửa sổ Tauri thật; Narrator/NVDA thật (tiêu chí P3-7) | #17, #20, #25 "chưa thử trong cửa sổ Tauri thật"; KE-HOACH P3-7 | máy thật | Người dùng (lead thêm `T3-x`) | Chờ người dùng |

### Kế hoạch giao (khối = một phiên)

| Khối | Phiên | Làn / thư mục | ID | Vòng |
|---|---|---|---|---|
| C-1 | phiên cũ `local_f8c3b63d-84ea-41ab-b096-7240f246cc24` | C: `crates/tos-core`, `tos-agent`, `tos-cli` | R-P1-6..13, R-P2-8 | 1 (hai PR liên tiếp) |
| W1-1 | phiên mới | W1: `crates/tos-win/src/settings/` | R-P2-1..4 | 1 |
| W2-1 | phiên cũ `local_26d19edf-ba2c-4cd2-82c0-85d165b5954c` | W2: `crates/tos-win/` trừ `settings/` | R-P3-3, R-P1-14, R-P2-5 | 1 |
| M-1 | phiên cũ `local_bcc775dc-3e84-4349-b74a-f7d639e3a0fb` | M: `docs/adr/` | R-P3-6, R-P1-16 | 1 (chỉ ADR); M-2 cài mã |
| U-1 | phiên cũ `local_1ee1c949-3c98-4ba5-913a-9953a7114bba` | U: `apps/gui/` | R-P3-1, R-P3-2 | 1 |
| Q-1 | phiên mới (phiên P0-9 chạy ở checkout chính, không có worktree) | Q: `testlab/`, `.github/` | R-P1-3..5 | 1 |
| vòng 2 | W1-2 (R-P2-6); W2-2 (`DeleteProfileW`, mở handle còn lại); M-2 (cài ADR 0009); C-2 (R-P1-14, R-P1-15, R-P2-9, R-P3-4, R-P3-7); T-2 (R-P1-17, phiên cũ `local_b5211b3b-2da9-422e-bc45-221d3275a4c0`); U-2 (R-P3-5, R-P3-7); Q-2 (job Playwright vào CI sau khi U-1 gộp) | | | giao khi vòng 1 gộp |
| vòng 3 | W1-3 (R-P2-7, Claude); C-3 (R-P2-10, sau quyết định R-P2-11) | | | |

## Nhật ký phiên

(Mục mới nhất ở trên cùng)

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

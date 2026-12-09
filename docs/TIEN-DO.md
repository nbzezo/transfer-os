# Tiến độ dự án Transfer OS

File này do agent **PM** (`.claude/agents/pm.md`) cập nhật. Người và agent khác không sửa tay;
muốn ghi tiến độ thì gọi PM (xem `AGENTS.md`, mục "Báo cáo tiến độ"). Trạng thái task lấy từ PR/CI,
không lấy từ lời tự khai.

Cập nhật lần cuối: 2026-12-09 07:19 (lead, sau khi gộp #24, #21, #18)

## Tổng quan

- **30/69 task Xong (43,5%)**; 0 Review; 0 Chặn; 39 Chờ.
- Phase hiện tại: **Phase 1 xong phần mã, còn P1-12 (E2E trên testlab, người dùng chạy trên VM)**; song song Phase 2 (vòng 1 đã gộp: P2-1, P2-4, P2-12, P2-14) và Phase 3 (P3-1..P3-5 đã gộp).
- PR mở: #23 (agent PM, chứa file này).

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
| Thư mục share trên 10.10.10.41 | — | chưa rõ (không thuộc task nào) | checkout chính | — | Chờ người dùng trả lời |
| P3-5: Kiểm tra trước, Đang chuyển, Hoàn tất, Hoàn tác | U | P3-5 | `lane/u-p3-5-chuyen-hoan-tac` / `sad-cartwright-ba20e2` | #19 (đã gộp) | Idle, có thể đóng |
| P3-4: màn Quét + Chọn | U | P3-4 | `lane/u-p3-4-quet-chon` / `magical-saha-b06cc6` | #22 (đã gộp) | Idle, có thể đóng |
| P3-3: màn Chào mừng + Kết nối | U | P3-3 | `lane/u-p3-3-chao-mung-ket-noi` / `trusting-lumiere-4882f4` | #20 (đã gộp) | Idle, có thể đóng |
| P1-11: tos-cli + nối API Windows thật | C | P1-11 | `lane/c-p1-cli` / `modest-proskuriakova-71cf82` | #16, #15 (đã gộp) | Idle, có thể đóng |
| (không có phiên riêng) | W | P2-1, P2-4, P2-12, P2-14 | `lane/w-p2-round1` / `w-p2-round1` | #18 (đã gộp) | — |
| Các phiên đã gộp xong (P1-5/6, P1-7..10, P1-1..3, P1-4, P0-6, P0-9, P0-7/8, P0-5) | — | — | — | #13, #10, #11, #12, #9, #6, #7, #5, #3 | Idle |

## Cần lead chú ý

**PR chờ gộp (gợi ý thứ tự):**
- Không còn PR mở ngoài #23 (file này). #15, #16, #19, #21, #18, #24 đã gộp 2026-12-09.

**Việc mới từ ADR 0008 (đã duyệt), cần giao:**
- Làn M: `Debug` viết tay che dữ liệu cho `SettingItem`, `JournalAction::Setting`, `RegData` + test; bỏ nối `{e}` của serde ở `tos-package/src/read.rs`, `tos-ipc/src/lib.rs`.
- Làn C: bỏ nối `{e}` của serde ở `tos-core/src/journal.rs`; cảnh báo gói chưa mã hóa khi `export`/`receive`.
- Làn U: cùng cảnh báo trong GUI (`vi.json`).
- Làn W + C: DACL thư mục journal (ADR 0007 mục 5). **Phải xong trước** P1-12 có Wi-Fi và trước khi gộp P2-11, P2-13.
- `AGENTS.md` mục Cấm: thêm quy tắc không ghi dạng serialize của dữ liệu mục ra log/thông báo (ADR 0008 mục 3).

**Lệch lời tự khai / thông tin:**
- Danh sách phiên báo PR #20 (P3-3) và #22 (P3-4) "mở", nhưng GitHub ghi cả hai **đã gộp** 2026-12-08 19:02. Đã ghi task Xong theo GitHub.

**Worktree có thể dọn (nhánh đã gộp):** `trusting-lumiere-4882f4` (#20), `magical-saha-b06cc6` (#22), `sad-cartwright-ba20e2` (#19), `modest-proskuriakova-71cf82` (#16), `m-adr-0008` (#21), `w-p2-round1` (#18). Nhánh `lane/c-p1-core`, `lane/m-p1-package`, `lane/t-p1-transport`, `lane/w-p1-profile-walk-backup`, `claude/lane-*` là nhánh cũ đã gộp, có thể xóa.

**Tồn đọng máy thật** (`docs/TON-DONG.md`): T0-1, T0-3, T0-4, T0-6, T0-7, T0-8 đều **chưa có kết quả**; T0-2, T0-5 hoãn tới P6-8.

**Việc kỹ thuật còn mở:** CI chưa chạy `spikes/` và `apps/gui` (làn Q), chưa xếp lịch. Việc để sau của P1-11 (log trên máy cũ, Ctrl+C khi `receive`, dọn `incoming`, test SID khác, ...) ghi ở `docs/TON-DONG.md` (#24). Từ review #18: hoàn tác biến môi trường của user ghi vào HKCU của tiến trình đang chạy, không theo `JournalEntry::user`, cần xử lý khi nối rollback cài đặt; `exclusion_patterns` của P2-14 trộn đường dẫn gốc hồ sơ và gốc ổ, cần tách khi nối vào `tos-cli`; `wlanapi.dll` liên kết trực tiếp (exe không chạy trên Windows Server không có WLAN).

## Nhật ký phiên

(Mục mới nhất ở trên cùng)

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

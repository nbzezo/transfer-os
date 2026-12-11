# Luật làm việc cho agent (Claude, Codex, người)

Dự án **Transfer OS**: chuyển máy Windows 11 cũ sang máy mới (dữ liệu, cài đặt, ứng dụng). Chỉ Windows 11; Windows 10 ngoài phạm vi, chỉ làm khi người dùng yêu cầu (P6-8).
Kế hoạch đầy đủ: `docs/KE-HOACH.md`. Đọc mục "Phase & task" để biết task của mình.

## Làn (lane) — mỗi làn chỉ sửa thư mục của mình

| Làn | Thư mục được sửa |
|---|---|
| M — hợp đồng | `crates/tos-model/`, `crates/tos-package/`, `crates/tos-ipc/`, `docs/schema/` |
| C — lõi | `crates/tos-core/`, `crates/tos-agent/`, `crates/tos-cli/` |
| W — API Windows | `crates/tos-win/` |
| T — đường truyền | `crates/tos-transport/` |
| A — ứng dụng | `crates/tos-apps/`, `rules/` |
| U — giao diện | `apps/gui/` |
| Q — kiểm thử & CI | `testlab/`, `.github/` |

- Sửa ngoài làn của mình (kể cả `Cargo.toml` gốc, `Cargo.lock` do thêm thư viện) → ghi rõ trong PR để lead gộp.
- **Không tự đổi hợp đồng** (kiểu công khai trong `tos-model`, trait, schema manifest, lệnh IPC). Cần đổi → đề xuất qua ADR trong `docs/adr/`, lead duyệt.

## Quy trình

1. Mỗi task một nhánh `lane/<làn>-<mô-tả-ngắn>` (worktree riêng nếu chạy song song), mở PR vào `main`.
2. Trước khi mở PR, cả 4 lệnh phải xanh:
   ```
   cargo fmt --check
   cargo clippy --all-targets -- -D warnings
   cargo test
   cargo build
   ```
3. "Xong" = CI xanh + tiêu chí trong `docs/KE-HOACH.md` đạt bằng kiểm tra tự động. Báo cáo tự khai không được tính.
4. Chỉ phiên lead được giao gộp vào `main`: điều phối gộp P4, làn C/T và việc làn M/A chung; Lead-P5 gộp P5;
   Lead-P6 gộp P6. Phiên làn, Codex và phiên cloud không tự gộp. PR chạm hợp đồng hay bảo mật cần lead chính đọc trước.
5. Xóa worktree (`git worktree remove`, xóa thư mục trong `.claude/worktrees/`, công cụ dọn worktree của app):
   - Trước khi xóa, tra danh sách phiên (`list_sessions`) để tìm phiên đang dùng worktree đó (thư mục làm việc
     hoặc nhánh trùng). Có phiên còn sống thì nhắn phiên ấy và chờ trả lời đồng ý; không xóa khi chưa có trả lời.
   - Chỉ xóa worktree của làn hoặc phase mình quản lý; worktree của lead khác thì nhờ lead đó xóa.
   - Kiểm không còn thay đổi chưa commit và nhánh đã đẩy lên remote; không xóa nhánh.
   - Dọn thư mục build (`target/`, `node_modules/`) thì không cần hỏi, nhưng không đụng worktree đang có phiên chạy `cargo`.

## Báo cáo tiến độ (agent PM)

Tiến độ dự án và các phiên nằm ở `docs/TIEN-DO.md`, chỉ agent **pm** (`.claude/agents/pm.md`) ghi file này.

- **Phiên Claude**: khi mở PR và khi kết thúc phiên, gọi agent `pm` chế độ `bao-cao-phien` với: phiên, làn,
  task ID, nhánh, PR, đã làm gì, kiểm tra đã chạy, còn lại, bị chặn, cần lead quyết gì.
- **Codex / người**: ghi các mục trên vào mô tả PR; lead gọi `pm` thay.
- **Lead**: gọi `pm` chế độ `tong-hop` trước khi giao việc mới hoặc gộp PR; commit `docs/TIEN-DO.md`
  cùng lúc gộp. PM luôn ghi vào bản ở checkout chính nên các worktree không xung đột.

## Phiên cloud

Phiên chạy trên cloud (container Linux) theo `docs/DONG-BO-CLOUD.md`: báo cáo qua phiên **Lead cloud**, không
gọi `pm`, **không commit `docs/TIEN-DO.md`**, nhận việc qua kênh đồng bộ trước khi làm, mỗi PR có mục "Bàn giao".
Không sửa `AGENTS.md`, `CLAUDE.md`, `.github/`, cấu hình lint/CI trừ khi được giao rõ. PR chạm ADR, schema, phụ thuộc
mới, hay mã mật khẩu/khóa/registry/ACL phải được lead chính đọc trước khi gộp.

## Cấm

- Nới hoặc xóa test cho qua; `#[allow(...)]` để né clippy mà không ghi lý do một dòng.
- Đọc chữ in ra của công cụ Windows (`netsh`, `schtasks`...) để quyết định: chữ bị dịch theo ngôn ngữ máy. Chỉ dùng mã thoát và file XML/JSON xuất ra.
- Gọi `vssadmin`, `wmic`, `reg save HKLM\SAM|SECURITY` (bị Defender coi là dấu hiệu ransomware/đánh cắp).
- Ghi lên máy nguồn. Máy nguồn chỉ được đọc. Ngoại lệ và việc mở trễ theo vai: ADR 0018; ngoại lệ mới phải sửa ADR đó.
- Đưa mật khẩu, khóa, token thật vào mã, test hoặc log.
- Ghi dạng serialize (`to_string`, `to_vec`, `Value::to_string`, `Display` của `Value`) của `Manifest`, `Item`,
  `Collected`, `SettingItem`, `payload`, `undo`, `JournalEntry`, `JournalAction`, `RegData` hay khung IPC mang chúng
  ra log hoặc thông báo; nối nguyên văn lỗi giải mã `serde_json` (`{e}`) vào thông báo, chỉ ghi `classify()`, dòng,
  cột. Log một mục chỉ dùng `ItemId`, `SettingKind`, `name` (ADR 0008).

## Quy ước mã

- Rust stable, edition 2024. `unsafe` chỉ trong `tos-win`, mỗi khối có một dòng `// SAFETY:` giải thích.
- Lỗi: `thiserror` trong thư viện, `anyhow` trong `tos-cli`/`tos-agent`.
- Thông báo cho người dùng bằng tiếng Việt; tên hàm, biến, log kỹ thuật bằng tiếng Anh.
